r"""G-17b 시드 SQL 파서 및 G-06 조건 평가기(테스트 하네스).

`data/postgres-init/95_seed_rules.sql`과 `\ir`로 연결된 규칙별 SQL 파일을 읽어
G-06a(`ConditionEvaluator.scala`: all/any, equal, in, not_in, contains, prefix,
regex, not_regex, raw.* 중첩 조회, ip_permission, on_missing=skip, 타입 불일치 RULE_ERROR)
계약대로 평가한다.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

PRIORITY_RANK = {"P1": 0, "P2": 1, "P3": 2}
SUPPORTED_OPS = {
    "equal",
    "in",
    "contains",
    "prefix",
    "regex",
    "not_in",
    "not_regex",
    "ip_permission",
}
DETECT_R001_PORTS = [22, 3389, 3306, 5432, 6379, 9092, 9200, 5140, 5141, 5142]
DETECT_ADMIN_POLICY = "arn:aws:iam::aws:policy/AdministratorAccess"
_LEGACY_PERMISSION_KEYS = ("ipProtocol", "fromPort", "toPort", "cidrIp", "cidrIpv6")
_PORT_PROTOCOLS = {"tcp", "udp", "6", "17"}
_INT_STR_PATTERN = re.compile(r"^-?[0-9]{1,5}$")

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


def build_cloudtrail_reference_rules() -> list[SeedRule]:
    """G-06b · G-16a · G-16b 정본 계약의 CloudTrail 규칙(R-001~R-005) 참조 정의.

    develop 통합 전 브랜치 독립 검증에서 95_seed_rules.sql에 아직 없는 CloudTrail 규칙을
    보완할 때 사용하며, 시드 SQL에 동일 ID가 존재하면 시드 SQL을 우선 사용한다.
    """
    ref_path = Path("<spec:G-06b/G-16a/G-16b>")
    return [
        SeedRule(
            id="R-001",
            name="관리 포트 전체 개방",
            engine="simple",
            source_types=("cloudtrail",),
            condition={
                "all": [
                    {"field": "event_name", "op": "equal", "value": "AuthorizeSecurityGroupIngress"},
                    {
                        "field": "raw.requestParameters",
                        "op": "ip_permission",
                        "value": {"cidrs": ["0.0.0.0/0", "::/0"], "ports": DETECT_R001_PORTS},
                    },
                ]
            },
            on_missing="skip",
            priority="P1",
            group_by="user",
            description="보안 그룹 인바운드에 관리·저장소·수집 포트를 전체 개방(G-16a)",
            source_file=ref_path,
        ),
        SeedRule(
            id="R-002",
            name="루트 계정 사용",
            engine="simple",
            source_types=("cloudtrail",),
            condition={"all": [{"field": "user_type", "op": "equal", "value": "Root"}]},
            on_missing="skip",
            priority="P1",
            group_by="cloud_account",
            description="AWS 루트 계정 활동(G-06b)",
            source_file=ref_path,
        ),
        SeedRule(
            id="R-003",
            name="활동 기록 중지·삭제",
            engine="simple",
            source_types=("cloudtrail",),
            condition={
                "all": [
                    {
                        "field": "event_name",
                        "op": "in",
                        "value": ["StopLogging", "DeleteTrail", "DeleteLogGroup"],
                    }
                ]
            },
            on_missing="skip",
            priority="P1",
            group_by="user",
            description="CloudTrail 또는 CloudWatch 로그 그룹 중지·삭제(G-16b)",
            source_file=ref_path,
        ),
        SeedRule(
            id="R-004",
            name="관리자 권한 부여",
            engine="simple",
            source_types=("cloudtrail",),
            condition={
                "all": [
                    {
                        "field": "event_name",
                        "op": "in",
                        "value": ["AttachUserPolicy", "AttachRolePolicy", "AttachGroupPolicy"],
                    },
                    {
                        "field": "raw.requestParameters.policyArn",
                        "op": "equal",
                        "value": DETECT_ADMIN_POLICY,
                    },
                ]
            },
            on_missing="skip",
            priority="P1",
            group_by="user",
            description="IAM 사용자·역할·그룹에 AdministratorAccess 정책 부착(G-16a)",
            source_file=ref_path,
        ),
        SeedRule(
            id="R-005",
            name="활동 기록 설정 변경",
            engine="simple",
            source_types=("cloudtrail",),
            condition={
                "all": [
                    {
                        "field": "event_name",
                        "op": "in",
                        "value": ["UpdateTrail", "PutEventSelectors"],
                    }
                ]
            },
            on_missing="skip",
            priority="P2",
            group_by="user",
            description="CloudTrail 설정 또는 이벤트 선택자 변경(G-16b)",
            source_file=ref_path,
        ),
    ]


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
    elif op == "ip_permission":
        if not isinstance(value, dict) or not isinstance(value.get("cidrs"), list) or not isinstance(value.get("ports"), list):
            raise ValueError("ip_permission의 value는 cidrs·ports 배열을 가진 객체여야 한다")


def _scalar_text(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        text = str(value)
        return text[:-2] if text.endswith(".0") else text
    return str(value)


def _lookup_field(field: str, event: dict[str, Any]) -> tuple[str, Any]:
    """필드 값을 조회한다. 반환: ('ok', value) | ('missing', field) | ('failed', reason)."""
    if not field.startswith("raw."):
        if field not in event or event[field] is None:
            return "missing", field
        return "ok", event[field]

    raw_val = event.get("raw")
    if raw_val is None:
        return "missing", "raw"
    if not isinstance(raw_val, str):
        return "failed", "raw 가 문자열이 아니다"
    try:
        parsed = json.loads(raw_val)
    except json.JSONDecodeError as exc:
        return "failed", f"raw 가 JSON으로 읽히지 않는다: {exc}"
    if not isinstance(parsed, dict):
        return "failed", "raw 가 JSON 객체가 아니다"

    current: Any = parsed
    walked = "raw"
    for step in field.split(".")[1:]:
        if not isinstance(current, dict):
            return "failed", f"'{walked}' 가 객체가 아니라 '{field}' 경로를 따라갈 수 없다"
        walked = f"{walked}.{step}"
        if step not in current or current[step] is None:
            return "missing", walked
        current = current[step]
    return "ok", current


def _parse_port(item: dict[str, Any], key: str) -> tuple[bool, int | None | str]:
    val = item.get(key)
    if val is None:
        return True, None
    if isinstance(val, bool):
        return False, f"권한 항목의 {key} 가 정수가 아니다: {val}"
    if isinstance(val, int):
        return True, val
    if isinstance(val, str) and _INT_STR_PATTERN.match(val.strip()):
        return True, int(val.strip())
    return False, f"권한 항목의 {key} 가 정수가 아니다: {val}"


def _extract_item_cidrs(item: dict[str, Any]) -> tuple[list[str], str | None]:
    cidrs: list[str] = []
    first_error: str | None = None

    def collect_ranges(node: Any, key: str) -> None:
        nonlocal first_error
        if node is None:
            return
        if isinstance(node, dict):
            items_node = node.get("items")
            if items_node is None:
                return
            arr = items_node
        else:
            arr = node
        if not isinstance(arr, list):
            if first_error is None:
                first_error = f"권한 항목의 대역 목록({key})이 목록이 아니다"
            return
        for entry in arr:
            if not isinstance(entry, dict):
                if first_error is None:
                    first_error = f"권한 항목의 대역 목록({key})에 객체가 아닌 항목이 있다"
                continue
            val = entry.get(key)
            if val is None:
                continue
            if isinstance(val, str):
                cidrs.append(val.strip())
            elif first_error is None:
                first_error = f"권한 항목의 {key} 가 문자열이 아니다"

    collect_ranges(item.get("ipRanges"), "cidrIp")
    collect_ranges(item.get("ipv6Ranges"), "cidrIpv6")
    for direct_key in ("cidrIp", "cidrIpv6"):
        direct_val = item.get(direct_key)
        if direct_val is None:
            continue
        if isinstance(direct_val, str):
            cidrs.append(direct_val.strip())
        elif first_error is None:
            first_error = f"권한 항목의 {direct_key} 가 문자열이 아니다"

    return cidrs, first_error


def _eval_ip_permission(field: str, expected: dict[str, Any], params: Any) -> EvalResult:
    if not isinstance(params, dict):
        return EvalResult("Failed", f"필드 '{field}' 의 값이 ip_permission 에 맞지 않는다(객체 필요)")

    permissions = params.get("ipPermissions")
    listed: list[Any] = []
    if permissions is None:
        listed = []
    elif isinstance(permissions, dict):
        items_node = permissions.get("items")
        if items_node is None:
            listed = []
        elif not isinstance(items_node, list):
            return EvalResult("Failed", "ipPermissions.items 가 목록이 아니다")
        else:
            listed = items_node
    elif isinstance(permissions, list):
        listed = permissions
    else:
        return EvalResult("Failed", "ipPermissions 가 객체 · 목록이 아니다")

    if listed:
        items = listed
    elif any(params.get(k) is not None for k in _LEGACY_PERMISSION_KEYS):
        items = [params]
    else:
        return EvalResult("Missing", f"{field}.ipPermissions")

    target_cidrs = set(expected["cidrs"])
    target_ports = [int(p) for p in expected["ports"]]
    first_error: str | None = None

    for item in items:
        if not isinstance(item, dict):
            if first_error is None:
                first_error = "ipPermissions.items 에 객체가 아닌 항목이 있다"
            continue

        proto_raw = item.get("ipProtocol")
        proto = _scalar_text(proto_raw).strip().lower() if proto_raw is not None else None
        port_hit = False
        if proto == "-1":
            port_hit = True
        elif proto in _PORT_PROTOCOLS:
            ok_from, from_port = _parse_port(item, "fromPort")
            if not ok_from:
                if first_error is None:
                    first_error = str(from_port)
                continue
            ok_to, to_port = _parse_port(item, "toPort")
            if not ok_to:
                if first_error is None:
                    first_error = str(to_port)
                continue
            if isinstance(from_port, int) and isinstance(to_port, int):
                lo, hi = min(from_port, to_port), max(from_port, to_port)
                port_hit = any(lo <= p <= hi for p in target_ports)
            elif isinstance(from_port, int):
                port_hit = from_port in target_ports
            elif isinstance(to_port, int):
                port_hit = to_port in target_ports

        if not port_hit:
            continue

        cidrs, cidr_err = _extract_item_cidrs(item)
        if any(c in target_cidrs for c in cidrs):
            return EvalResult("Matched")
        if cidr_err is not None and first_error is None:
            first_error = cidr_err

    if first_error is not None:
        return EvalResult("Failed", first_error)
    return EvalResult("NotMatched")


def _eval_leaf(cond: dict[str, Any], event: dict[str, Any]) -> EvalResult:
    field = cond["field"]
    op = cond["op"]
    expected = cond["value"]

    status, actual = _lookup_field(field, event)
    if status == "missing":
        return EvalResult("Missing", str(actual))
    if status == "failed":
        return EvalResult("Failed", str(actual))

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

    if op == "ip_permission":
        return _eval_ip_permission(field, expected, actual)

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
