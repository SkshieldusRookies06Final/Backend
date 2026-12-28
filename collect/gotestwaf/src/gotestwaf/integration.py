"""G18-T-005: 허가된 대상 ALB 대상 필수 공격 3회 통합시험 및 WAF allow 로그·알림 대조 모듈."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import inspect
import json
import time
from typing import Any, Callable
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

from gotestwaf.ground_truth import (
    GroundTruthPostError,
    _default_http_post,
    _format_utc_iso,
    build_ground_truth_payload,
    post_ground_truth,
)
from gotestwaf.mapping import TechniqueMapping, TechniqueRuleMap, load_technique_map, resolve_expected_rules
from gotestwaf.runner import (
    GOTESTWAF_DOCKER_IMAGE,
    MIN_RUN_INTERVAL_SECONDS,
    CommandRunner,
    ExecutionError,
    PreconditionError,
    RateLimitConfig,
    RunConfig,
    _to_utc,
    execute_gotestwaf,
    validate_preconditions,
    validate_rate_limit,
)

DEFAULT_LOG_WAIT_SECONDS = 90.0
DEFAULT_ALERT_WAIT_SECONDS = 60.0
DEFAULT_POLL_INTERVAL_SECONDS = 2.0
DEFAULT_MAX_UNDELIVERED_RETRIES = 0
DEFAULT_HTTP_TIMEOUT_SECONDS = 10.0
DEFAULT_BLOCKLIST_PROBE_COOLDOWN_SECONDS = 1.1

STATUS_DETECTED = "detected"
STATUS_MISSED = "missed"
STATUS_UNDELIVERED = "undelivered"

DEMO_R010_PRIORITY = "P2"


class IntegrationQueryError(RuntimeError):
    """이벤트 검색(GET /events) 또는 알림 조회(GET /alerts) API 호출 실패 예외."""


@dataclass(frozen=True)
class IntegrationConfig:
    """G18-T-005 클라우드 통합시험 설정."""

    target_url: str
    allowed_target: str
    source_ip: str
    api_base_url: str
    token: str
    purpose: str = "eval"
    blocklist_empty: bool | None = None
    blocklist_check_url: str | None = None
    rate: RateLimitConfig = field(default_factory=RateLimitConfig)
    execution_mode: str = "docker"
    docker_image: str = GOTESTWAF_DOCKER_IMAGE
    binary_path: str = "gotestwaf"
    skip_waf_block_check: bool = True
    min_interval_seconds: int = MIN_RUN_INTERVAL_SECONDS
    log_wait_seconds: float = DEFAULT_LOG_WAIT_SECONDS
    alert_wait_seconds: float = DEFAULT_ALERT_WAIT_SECONDS
    poll_interval_seconds: float = DEFAULT_POLL_INTERVAL_SECONDS
    max_undelivered_retries: int = DEFAULT_MAX_UNDELIVERED_RETRIES
    techniques: tuple[str, ...] | None = None
    events_endpoint: str | None = None
    alerts_endpoint: str | None = None
    ground_truth_endpoint: str | None = None
    http_timeout_seconds: float = DEFAULT_HTTP_TIMEOUT_SECONDS
    blocklist_probe_cooldown_seconds: float = DEFAULT_BLOCKLIST_PROBE_COOLDOWN_SECONDS

    def resolved_events_url(self) -> str:
        if self.events_endpoint and self.events_endpoint.strip():
            return self.events_endpoint.strip()
        base = (self.api_base_url or "").strip().rstrip("/")
        return f"{base}/events" if base else ""

    def resolved_alerts_url(self) -> str:
        if self.alerts_endpoint and self.alerts_endpoint.strip():
            return self.alerts_endpoint.strip()
        base = (self.api_base_url or "").strip().rstrip("/")
        return f"{base}/alerts" if base else ""

    def resolved_ground_truth_url(self) -> str:
        if self.ground_truth_endpoint and self.ground_truth_endpoint.strip():
            return self.ground_truth_endpoint.strip()
        base = (self.api_base_url or "").strip().rstrip("/")
        return f"{base}/ground-truth" if base else ""


@dataclass(frozen=True)
class TrialOutcome:
    """단일 기법·단일 회차 실행 및 대조 결과."""

    technique: str
    attempt: int
    expected_rules: tuple[str, ...]
    started_at: datetime
    ended_at: datetime
    waf_allow_delivered: bool
    matched_rule_ids: tuple[str, ...]
    status: str
    retries_used: int = 0
    ground_truth_id: str | None = None
    reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "technique": self.technique,
            "attempt": self.attempt,
            "expected_rules": list(self.expected_rules),
            "started_at": _format_utc_iso(self.started_at),
            "ended_at": _format_utc_iso(self.ended_at),
            "waf_allow_delivered": self.waf_allow_delivered,
            "matched_rule_ids": list(self.matched_rule_ids),
            "status": self.status,
            "retries_used": self.retries_used,
            "ground_truth_id": self.ground_truth_id,
            "reason": self.reason,
        }


@dataclass(frozen=True)
class IntegrationReport:
    """G18-T-005 전체 통합시험 결과 및 미탐 기록."""

    purpose: str
    target_url: str
    source_ip: str
    trials: tuple[TrialOutcome, ...]
    skipped_techniques: tuple[str, ...] = ()

    @property
    def total_count(self) -> int:
        return len(self.trials)

    @property
    def detected_count(self) -> int:
        return sum(1 for t in self.trials if t.status == STATUS_DETECTED)

    @property
    def missed_trials(self) -> tuple[TrialOutcome, ...]:
        return tuple(t for t in self.trials if t.status == STATUS_MISSED)

    @property
    def undelivered_trials(self) -> tuple[TrialOutcome, ...]:
        return tuple(t for t in self.trials if t.status == STATUS_UNDELIVERED)

    @property
    def missed_count(self) -> int:
        return len(self.missed_trials)

    @property
    def undelivered_count(self) -> int:
        return len(self.undelivered_trials)

    @property
    def passed(self) -> bool:
        return self.total_count > 0 and self.missed_count == 0 and self.undelivered_count == 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "purpose": self.purpose,
            "target_url": self.target_url,
            "source_ip": self.source_ip,
            "passed": self.passed,
            "skipped_techniques": list(self.skipped_techniques),
            "summary": {
                "total": self.total_count,
                "detected": self.detected_count,
                "missed": self.missed_count,
                "undelivered": self.undelivered_count,
            },
            "missed_records": [t.to_dict() for t in self.missed_trials],
            "undelivered_records": [t.to_dict() for t in self.undelivered_trials],
            "trials": [t.to_dict() for t in self.trials],
        }

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), ensure_ascii=False, indent=indent)


EventsFetcher = Callable[[str, datetime, datetime], list[dict[str, Any]]]
AlertsFetcher = Callable[..., list[dict[str, Any]]]
HttpGetter = Callable[[str, dict[str, str], float], tuple[int, str]]
HttpHeadProbe = Callable[[str, float], tuple[int, str]]
BlocklistChecker = Callable[[], bool]
GroundTruthSender = Callable[[str, dict[str, str], bytes, float], tuple[int, str]]


def parse_utc_timestamp(value: Any) -> datetime | None:
    """ISO 8601 문자열(Z 또는 오프셋 포함)을 UTC datetime으로 파싱한다."""
    if not isinstance(value, str):
        return None
    cleaned = value.strip()
    if not cleaned:
        return None
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    try:
        return _to_utc(datetime.fromisoformat(cleaned))
    except ValueError:
        return None


def _extract_items(payload: Any, keys: tuple[str, ...]) -> list[dict[str, Any]]:
    if isinstance(payload, list):
        return [item for item in payload if isinstance(item, dict)]
    if isinstance(payload, dict):
        for key in keys:
            candidate = payload.get(key)
            if isinstance(candidate, list):
                return [item for item in candidate if isinstance(item, dict)]
    return []


def extract_matched_rule_ids(alert: dict[str, Any]) -> set[str]:
    """알림의 matched_rules(객체 배열 또는 문자열 배열)에서 규칙 ID 집합을 추출한다."""
    raw = alert.get("matched_rules")
    if not isinstance(raw, list):
        return set()

    rule_ids: set[str] = set()
    for entry in raw:
        if isinstance(entry, str):
            cleaned = entry.strip()
            if cleaned:
                rule_ids.add(cleaned)
        elif isinstance(entry, dict):
            rule_id = entry.get("rule_id")
            if isinstance(rule_id, str) and rule_id.strip():
                rule_ids.add(rule_id.strip())
    return rule_ids


def matches_alert_source_ip(alert: dict[str, Any], source_ip: str) -> bool:
    """알림이 해당 출발지 IP(src_ip / group.src_ip / matched_rules[].group.src_ip)에 속하는지 확인한다."""
    expected = source_ip.strip()
    if not expected:
        return False

    for direct_key in ("src_ip", "target"):
        val = alert.get(direct_key)
        if isinstance(val, str) and val.strip() == expected:
            return True

    group = alert.get("group")
    if isinstance(group, dict):
        if str(group.get("src_ip", "")).strip() == expected:
            return True

    raw_rules = alert.get("matched_rules")
    if isinstance(raw_rules, list):
        for entry in raw_rules:
            if isinstance(entry, dict):
                entry_group = entry.get("group")
                if isinstance(entry_group, dict) and str(entry_group.get("src_ip", "")).strip() == expected:
                    return True

    return False


def find_matching_waf_events(
    events: list[dict[str, Any]],
    *,
    source_ip: str,
    started_at: datetime,
    ended_at: datetime,
    expected_action: str = "allow",
    log_wait_seconds: float = DEFAULT_LOG_WAIT_SECONDS,
) -> list[dict[str, Any]]:
    """이번 실행 구간 내 해당 출발지·기대 action(allow 또는 demo의 deny)의 AWS WAF 이벤트만 걸러 반환한다."""
    start_utc = _to_utc(started_at)
    upper_utc = _to_utc(ended_at) + timedelta(seconds=max(0.0, log_wait_seconds))
    expected_ip = source_ip.strip()
    target_action = expected_action.strip().lower()

    matched: list[dict[str, Any]] = []
    for event in events:
        if str(event.get("source_type", "")).strip() != "aws_waf":
            continue
        if str(event.get("action", "")).strip().lower() != target_action:
            continue
        if str(event.get("src_ip", "")).strip() != expected_ip:
            continue

        event_ts = (
            parse_utc_timestamp(event.get("@timestamp"))
            or parse_utc_timestamp(event.get("occurred_at"))
            or parse_utc_timestamp(event.get("timestamp"))
        )
        if event_ts is None:
            continue
        if start_utc <= event_ts <= upper_utc:
            matched.append(event)
    return matched


def find_matching_waf_allow_events(
    events: list[dict[str, Any]],
    *,
    source_ip: str,
    started_at: datetime,
    ended_at: datetime,
    log_wait_seconds: float = DEFAULT_LOG_WAIT_SECONDS,
) -> list[dict[str, Any]]:
    """이번 실행 구간 내 해당 출발지의 AWS WAF allow 이벤트만 걸러 반환한다."""
    return find_matching_waf_events(
        events,
        source_ip=source_ip,
        started_at=started_at,
        ended_at=ended_at,
        expected_action="allow",
        log_wait_seconds=log_wait_seconds,
    )


def find_matching_alerts(
    alerts: list[dict[str, Any]],
    *,
    source_ip: str,
    expected_rules: list[str] | tuple[str, ...],
    started_at: datetime,
    ended_at: datetime,
    alert_wait_seconds: float = DEFAULT_ALERT_WAIT_SECONDS,
) -> tuple[list[dict[str, Any]], set[str]]:
    """이번 실행 구간 내 해당 출발지의 알림 중 기대 규칙을 모두 포함한 알림을 찾는다.

    이전 실행의 알림(occurred_at < started_at)은 제외하여 앞선 실행 결과가 섞이지 않도록 한다.
    """
    start_utc = _to_utc(started_at)
    upper_utc = _to_utc(ended_at) + timedelta(seconds=max(0.0, alert_wait_seconds))
    expected_set = {rule.strip() for rule in expected_rules if rule.strip()}

    matched_alerts: list[dict[str, Any]] = []
    observed_rule_ids: set[str] = set()
    for alert in alerts:
        if not matches_alert_source_ip(alert, source_ip):
            continue

        occurred_at = parse_utc_timestamp(alert.get("occurred_at")) or parse_utc_timestamp(alert.get("@timestamp"))
        if occurred_at is None:
            continue
        if not (start_utc <= occurred_at <= upper_utc):
            continue

        rule_ids = extract_matched_rule_ids(alert)
        observed_rule_ids.update(rule_ids)
        if expected_set and expected_set.issubset(rule_ids):
            matched_alerts.append(alert)

    return matched_alerts, observed_rule_ids


def _default_http_get(url: str, headers: dict[str, str], timeout: float) -> tuple[int, str]:
    req = Request(url=url, headers=headers, method="GET")
    try:
        with urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read().decode("utf-8", errors="replace")
    except HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")
        return exc.code, detail
    # [수정] 응답이 없어 시간 초과(TimeoutError)된 경우도 함께 잡는다. URLError는 OSError에 포함된다.
    except OSError as exc:
        raise IntegrationQueryError(f"API 연결 실패({url}): {getattr(exc, 'reason', exc)}") from exc


def make_http_events_fetcher(
    endpoint_url: str,
    token: str,
    *,
    timeout: float = DEFAULT_HTTP_TIMEOUT_SECONDS,
    getter: HttpGetter | None = None,
) -> EventsFetcher:
    """GET /events에서 AWS WAF 이벤트를 조회하는 기본 fetcher를 만든다.

    쿼리는 G-08 명세의 요청 표를 따른다. action은 표에 없어 400이므로 받은 뒤에 거른다.
    """
    get_fn = getter or _default_http_get
    base_url = endpoint_url.strip()
    headers = {"Authorization": f"Bearer {token.strip()}", "Accept": "application/json"}

    def _fetch(source_ip: str, started_at: datetime, upper_bound: datetime) -> list[dict[str, Any]]:
        query = urlencode(
            {
                "source_type": "aws_waf",
                "src_ip": source_ip.strip(),
                "from": _format_utc_iso(started_at),
                "to": _format_utc_iso(upper_bound),
            }
        )
        url = f"{base_url}?{query}"
        status, body = get_fn(url, headers, timeout)
        if status != 200:
            raise IntegrationQueryError(f"이벤트 조회 실패(status={status}): {body}")
        try:
            parsed = json.loads(body) if body.strip() else []
        except json.JSONDecodeError as exc:
            raise IntegrationQueryError(f"이벤트 응답 JSON 파싱 실패: {exc}") from exc
        return _extract_items(parsed, ("items", "events", "data", "content"))

    return _fetch


def _default_http_head(url: str, timeout: float) -> tuple[int, str]:
    req = Request(url=url, headers={"User-Agent": "Mozilla/5.0"}, method="HEAD")
    try:
        with urlopen(req, timeout=timeout) as resp:
            return resp.status, ""
    except HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")
        return exc.code, detail
    # [수정] 응답이 없어 시간 초과(TimeoutError)된 경우도 함께 잡는다. URLError는 OSError에 포함된다.
    except OSError as exc:
        raise PreconditionError(f"대상 ALB 차단 상태 확인 실패({url}): {getattr(exc, 'reason', exc)}") from exc


def make_http_alerts_fetcher(
    endpoint_url: str,
    token: str,
    *,
    timeout: float = DEFAULT_HTTP_TIMEOUT_SECONDS,
    getter: HttpGetter | None = None,
) -> AlertsFetcher:
    """GET /alerts 엔드포인트에서 G-07 공식 쿼리(status·priority)로 알림 목록을 조회하는 fetcher를 만든다.

    G-07_AlertFeed.md 기준 GET /alerts는 status와 priority만 지원하며 모르는 쿼리(src_ip·start·end)는
    무시하고 priority(P1→P2→P3) · occurred_at DESC 순으로 앞 100건만 돌려준다.
    따라서 기대 규칙의 priority로 좁혀 조회해 P1 100건 적체로 P2·P3 알림이 밀리지 않게 한다.
    """
    get_fn = getter or _default_http_get
    base_url = endpoint_url.strip()
    headers = {"Authorization": f"Bearer {token.strip()}", "Accept": "application/json"}

    def _fetch(
        source_ip: str,
        started_at: datetime,
        upper_bound: datetime,
        *,
        priorities: tuple[str, ...] | None = None,
        statuses: tuple[str, ...] = ("NEW", "ACK"),
    ) -> list[dict[str, Any]]:
        params: list[tuple[str, str]] = []
        for st in statuses:
            cleaned_st = st.strip().upper()
            if cleaned_st:
                params.append(("status", cleaned_st))
        if priorities:
            for prio in priorities:
                cleaned_prio = prio.strip().upper()
                if cleaned_prio:
                    params.append(("priority", cleaned_prio))
        query = urlencode(params)
        url = f"{base_url}?{query}" if query else base_url
        status, body = get_fn(url, headers, timeout)
        if status != 200:
            raise IntegrationQueryError(f"알림 조회 실패(status={status}): {body}")
        try:
            parsed = json.loads(body) if body.strip() else []
        except json.JSONDecodeError as exc:
            raise IntegrationQueryError(f"알림 응답 JSON 파싱 실패: {exc}") from exc
        return _extract_items(parsed, ("items", "alerts", "data", "content"))

    return _fetch


def _priority_search_order(priority: str) -> tuple[str, ...]:
    """기대 규칙 등급부터 상위 등급 순으로 개별 조회 순서를 반환한다.

    한 이벤트가 상위 등급 규칙과 함께 걸리면 알림의 대표 priority가 상위 등급으로 저장되므로(02-3_Alert.md),
    기대 등급을 먼저 조회하고 못 찾으면 상위 등급을 등급별로 따로 조회한다(묶어 조회하면 P1 100건에 밀림).
    """
    cleaned = (priority or "").strip().upper()
    if cleaned == "P3":
        return ("P3", "P2", "P1")
    if cleaned == "P2":
        return ("P2", "P1")
    return ("P1",)


def _fetcher_accepts_priorities(fetcher: AlertsFetcher) -> bool:
    try:
        sig = inspect.signature(fetcher)
    except (TypeError, ValueError):
        return False
    params = sig.parameters
    return "priorities" in params or any(
        p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values()
    )


def _call_alerts_fetcher(
    fetcher: AlertsFetcher,
    *,
    source_ip: str,
    started_at: datetime,
    upper_bound: datetime,
    priorities: tuple[str, ...] | None,
) -> list[dict[str, Any]]:
    """priorities 키워드 인자를 지원하는 fetcher에는 등급 필터를 전달하고, 3-인자 테스트 fetcher도 호환한다."""
    if _fetcher_accepts_priorities(fetcher):
        return fetcher(source_ip, started_at, upper_bound, priorities=priorities)
    return fetcher(source_ip, started_at, upper_bound)


def _select_target_mappings(
    rule_map: TechniqueRuleMap,
    requested_techniques: tuple[str, ...] | None,
    *,
    gotestwaf_only: bool = False,
) -> tuple[list[TechniqueMapping], tuple[str, ...]]:
    if not requested_techniques:
        if gotestwaf_only:
            supported = rule_map.supported_required_mappings()
            skipped = tuple(m.technique for m in rule_map.required_mappings() if not m.test_case)
            return supported, skipped
        return rule_map.required_mappings(), ()
    return [rule_map.get(name) for name in requested_techniques], ()


def _verify_eval_blocklist_empty(
    config: IntegrationConfig,
    *,
    blocklist_checker: BlocklistChecker | None = None,
    head_probe: HttpHeadProbe | None = None,
    getter: HttpGetter | None = None,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> None:
    """평가용(eval) 실행 전 AWS WAF 차단 목록이 비어 있는지 실제로 확인한다."""
    if config.purpose.strip() != "eval":
        return

    if config.blocklist_empty is False:
        raise PreconditionError("평가용(eval) 실행 전 WAF 차단 목록이 비어 있어야 합니다.")

    if blocklist_checker is not None:
        if not blocklist_checker():
            raise PreconditionError("차단 목록 확인 결과 비어 있지 않아 평가용(eval) 실행을 중단합니다.")
        return

    if config.blocklist_check_url and config.blocklist_check_url.strip():
        get_fn = getter or _default_http_get
        headers = {"Authorization": f"Bearer {config.token.strip()}", "Accept": "application/json"}
        status, body = get_fn(config.blocklist_check_url.strip(), headers, config.http_timeout_seconds)
        if status != 200:
            raise PreconditionError(f"차단 목록 확인 API 조회 실패(status={status}): {body}")
        try:
            parsed = json.loads(body) if body.strip() else []
        except json.JSONDecodeError as exc:
            raise PreconditionError(f"차단 목록 응답 JSON 파싱 실패: {exc}") from exc
        items = _extract_items(parsed, ("items", "blocked_ips", "data", "content"))
        if items:
            raise PreconditionError(
                f"차단 IP 목록이 비어 있지 않습니다({len(items)}건). 평가용(eval) 실행을 중단합니다."
            )
        return

    if config.blocklist_empty is True:
        return

    # AWS 자격 증명을 쓰지 않는 G-18 제약 하에서, 대상 ALB에 무해한 HEAD 1건으로 현재 IP 차단(403) 여부를 실측 확인한다.
    probe_fn = head_probe or _default_http_head
    status, _ = probe_fn(config.target_url.strip(), config.http_timeout_seconds)
    if status == 403:
        raise PreconditionError(
            "대상 ALB 사전 확인에서 403 차단 응답이 반환되었습니다. "
            "AWS WAF 차단 목록을 비운 뒤 평가용(eval) 시험을 실행하세요."
        )
    # 차단 확인 요청(1건) 직후 GoTestWAF 초기 요청(2건)이 같은 1초 창에 겹쳐 초당 3건이 되지 않도록 1초 넘게 대기한다.
    cooldown = max(DEFAULT_BLOCKLIST_PROBE_COOLDOWN_SECONDS, float(config.blocklist_probe_cooldown_seconds))
    sleep_fn(cooldown)


def _probe_ground_truth_endpoint(
    endpoint_url: str,
    token: str,
    *,
    timeout: float,
    sender: GroundTruthSender | None = None,
) -> None:
    """공격 발사 전 POST /ground-truth 경로 존재·인증 유효성을 빈 본문({}) 400 응답으로 무해 확인한다."""
    send_fn = sender or _default_http_post
    headers = {
        "Content-Type": "application/json",
        "Authorization": f"Bearer {token.strip()}",
    }
    status, body = send_fn(endpoint_url, headers, b"{}", timeout)
    # G-14 명세: 필수 칸 누락 빈 객체는 DB에 0행 저장 후 400 INVALID_PARAM 반환.
    if status == 400:
        return
    if status in (401, 403):
        raise PreconditionError(f"검증 데이터 API 인증 실패(status={status}): {body}")
    if status == 404:
        raise PreconditionError(f"검증 데이터 API 경로를 찾을 수 없습니다(status=404, url={endpoint_url}): {body}")
    raise GroundTruthPostError(f"검증 데이터 API 사전 점검 실패(status={status}): {body}")


def _validate_integration_readiness(
    config: IntegrationConfig,
    target_mappings: list[TechniqueMapping],
    *,
    command_runner: CommandRunner | None,
    ground_truth_sender: GroundTruthSender | None,
    events_fetcher: EventsFetcher | None,
    alerts_fetcher: AlertsFetcher | None,
    fetch_events: EventsFetcher,
    fetch_alerts: AlertsFetcher,
    clock: Callable[[], datetime],
    sleep_fn: Callable[[float], None] = time.sleep,
    blocklist_checker: BlocklistChecker | None = None,
    head_probe: HttpHeadProbe | None = None,
    blocklist_getter: HttpGetter | None = None,
    ground_truth_probe: GroundTruthSender | None = None,
) -> None:
    """공격을 단 1건도 보내기 전에 설정·권한·차단 목록·API 준비 상태를 모두 검증한다."""
    if not (config.source_ip or "").strip():
        raise PreconditionError("출발지 IP(source_ip)가 비어 있습니다.")
    if not (config.token or "").strip():
        raise PreconditionError("인증 토큰(token)이 비어 있습니다.")

    events_url = config.resolved_events_url()
    alerts_url = config.resolved_alerts_url()
    gt_url = config.resolved_ground_truth_url()
    if not events_url:
        raise PreconditionError("이벤트 조회 API 주소(api_base_url 또는 events_endpoint)가 비어 있습니다.")
    if not alerts_url:
        raise PreconditionError("알림 조회 API 주소(api_base_url 또는 alerts_endpoint)가 비어 있습니다.")
    if not gt_url:
        raise PreconditionError("검증 데이터 API 주소(api_base_url 또는 ground_truth_endpoint)가 비어 있습니다.")

    validate_rate_limit(config.rate)

    # 차단 목록은 별도 실측 검증하므로 여기서는 대상 URL·용도 및 명시적 False 차단만 먼저 검증한다.
    pre_blocklist_flag = False if config.blocklist_empty is False else True
    sample_mapping = target_mappings[0]
    validate_preconditions(
        RunConfig(
            target_url=config.target_url,
            purpose=config.purpose,
            technique=sample_mapping.technique,
            expected_rules=list(sample_mapping.expected_rules),
        ),
        allowed_target=config.allowed_target,
        blocklist_empty=pre_blocklist_flag,
    )

    _verify_eval_blocklist_empty(
        config,
        blocklist_checker=blocklist_checker,
        head_probe=head_probe,
        getter=blocklist_getter,
        sleep_fn=sleep_fn,
    )

    # 실제 HTTP 연동(또는 명시적 probe 주입) 시 공격 전 API 연결·인증·경로를 확인한다.
    if ground_truth_probe is not None or (command_runner is None and ground_truth_sender is None):
        _probe_ground_truth_endpoint(
            gt_url,
            config.token,
            timeout=config.http_timeout_seconds,
            sender=ground_truth_probe,
        )

    if command_runner is None and events_fetcher is None:
        now = _to_utc(clock())
        fetch_events(config.source_ip, now - timedelta(seconds=60), now)

    if command_runner is None and alerts_fetcher is None:
        now = _to_utc(clock())
        _call_alerts_fetcher(
            fetch_alerts,
            source_ip=config.source_ip,
            started_at=now - timedelta(seconds=60),
            upper_bound=now,
            priorities=("P1",),
        )


def _wait_for_run_interval(
    last_finished_at: datetime | None,
    *,
    min_interval_seconds: int,
    now_fn: Callable[[], datetime],
    sleep_fn: Callable[[float], None],
) -> None:
    if last_finished_at is None:
        return
    elapsed = (_to_utc(now_fn()) - _to_utc(last_finished_at)).total_seconds()
    required_wait = (min_interval_seconds + 1.0) - elapsed
    if required_wait > 0:
        sleep_fn(required_wait)


def _poll_waf_events(
    fetcher: EventsFetcher,
    *,
    source_ip: str,
    started_at: datetime,
    ended_at: datetime,
    expected_action: str,
    log_wait_seconds: float,
    poll_interval_seconds: float,
    now_fn: Callable[[], datetime],
    sleep_fn: Callable[[float], None],
) -> list[dict[str, Any]]:
    deadline = _to_utc(ended_at) + timedelta(seconds=max(0.0, log_wait_seconds))
    while True:
        raw_events = fetcher(source_ip, _to_utc(started_at), deadline)
        matched = find_matching_waf_events(
            raw_events,
            source_ip=source_ip,
            started_at=started_at,
            ended_at=ended_at,
            expected_action=expected_action,
            log_wait_seconds=log_wait_seconds,
        )
        if matched:
            return matched

        remaining = (deadline - _to_utc(now_fn())).total_seconds()
        if remaining <= 0 or poll_interval_seconds <= 0:
            return []
        sleep_fn(min(poll_interval_seconds, remaining))


def _poll_expected_alerts(
    fetcher: AlertsFetcher,
    *,
    source_ip: str,
    expected_rules: list[str],
    expected_priorities: tuple[str, ...],
    started_at: datetime,
    ended_at: datetime,
    alert_wait_seconds: float,
    poll_interval_seconds: float,
    now_fn: Callable[[], datetime],
    sleep_fn: Callable[[float], None],
) -> tuple[list[dict[str, Any]], set[str]]:
    deadline = _to_utc(ended_at) + timedelta(seconds=max(0.0, alert_wait_seconds))
    observed_all: set[str] = set()
    supports_priorities = _fetcher_accepts_priorities(fetcher)
    priority_queries: tuple[tuple[str, ...] | None, ...] = (
        tuple((prio,) for prio in expected_priorities) if (supports_priorities and expected_priorities) else (None,)
    )

    while True:
        for prio_filter in priority_queries:
            raw_alerts = _call_alerts_fetcher(
                fetcher,
                source_ip=source_ip,
                started_at=_to_utc(started_at),
                upper_bound=deadline,
                priorities=prio_filter,
            )
            matched, observed = find_matching_alerts(
                raw_alerts,
                source_ip=source_ip,
                expected_rules=expected_rules,
                started_at=started_at,
                ended_at=ended_at,
                alert_wait_seconds=alert_wait_seconds,
            )
            observed_all.update(observed)
            if matched:
                return matched, observed_all

        remaining = (deadline - _to_utc(now_fn())).total_seconds()
        if remaining <= 0 or poll_interval_seconds <= 0:
            return [], observed_all
        sleep_fn(min(poll_interval_seconds, remaining))


def run_cloud_integration_suite(
    config: IntegrationConfig,
    *,
    rule_map: TechniqueRuleMap | None = None,
    command_runner: CommandRunner | None = None,
    ground_truth_sender: GroundTruthSender | None = None,
    events_fetcher: EventsFetcher | None = None,
    alerts_fetcher: AlertsFetcher | None = None,
    now_fn: Callable[[], datetime] | None = None,
    sleep_fn: Callable[[float], None] | None = None,
    blocklist_checker: BlocklistChecker | None = None,
    head_probe: HttpHeadProbe | None = None,
    blocklist_getter: HttpGetter | None = None,
    ground_truth_probe: GroundTruthSender | None = None,
    on_trial_complete: Callable[[TrialOutcome], None] | None = None,
) -> IntegrationReport:
    """G18-T-005: 필수 공격 기법별 3회 시험, 검증데이터 기록, WAF 로그·알림 대조를 수행한다.

    - 공격을 1건도 보내기 전에 설정·차단 목록·기록/조회 API 준비 상태를 먼저 검증한다.
    - 이전 시험 종료~다음 시작 120초 초과 간격을 매 실행(재시험 포함)마다 강제한다.
    - G-18 명세("실행 한 번에 검증 데이터 한 줄")에 따라 공격 직후 검증 데이터를 즉시 1줄 기록한다.
    - 기본 max_undelivered_retries는 0이며, 명시적으로 켠 경우에만 WAF 로그 미도달 시 재시험한다.
    - WAF 로그는 도달했으나 기대 규칙 알림이 없으면 재시험하지 않고 미탐(missed)으로 기록한다.
    """
    if config.max_undelivered_retries < 0:
        raise PreconditionError(f"max_undelivered_retries는 0 이상이어야 합니다: {config.max_undelivered_retries}")

    loaded_map = rule_map or load_technique_map()
    target_mappings, skipped_techniques = _select_target_mappings(
        loaded_map,
        config.techniques,
        gotestwaf_only=(command_runner is None),
    )
    if not target_mappings:
        raise PreconditionError("실행할 필수 공격 기법이 비어 있습니다.")

    # 사용자가 명시적으로 고른 기법 중 GoTestWAF 0.5.11 시험이 없는 경우 공격 전에 멈춘다.
    if command_runner is None:
        unsupported = [m.technique for m in target_mappings if not m.test_case]
        if unsupported:
            raise PreconditionError(f"GoTestWAF 0.5.11에 맞는 시험이 없는 기법입니다: {', '.join(unsupported)}")

    clock = now_fn or (lambda: datetime.now(timezone.utc))
    sleeper = sleep_fn or time.sleep
    fetch_events = events_fetcher or make_http_events_fetcher(
        config.resolved_events_url(),
        config.token,
        timeout=config.http_timeout_seconds,
    )
    fetch_alerts = alerts_fetcher or make_http_alerts_fetcher(
        config.resolved_alerts_url(),
        config.token,
        timeout=config.http_timeout_seconds,
    )

    _validate_integration_readiness(
        config,
        target_mappings,
        command_runner=command_runner,
        ground_truth_sender=ground_truth_sender,
        events_fetcher=events_fetcher,
        alerts_fetcher=alerts_fetcher,
        fetch_events=fetch_events,
        fetch_alerts=fetch_alerts,
        clock=clock,
        sleep_fn=sleeper,
        blocklist_checker=blocklist_checker,
        head_probe=head_probe,
        blocklist_getter=blocklist_getter,
        ground_truth_probe=ground_truth_probe,
    )

    expected_action = "deny" if config.purpose.strip() == "demo" else "allow"
    trials: list[TrialOutcome] = []
    last_finished_at: datetime | None = None

    try:
        for mapping in target_mappings:
            expected_rules = resolve_expected_rules(mapping.technique, config.purpose, loaded_map)
            base_priority = DEMO_R010_PRIORITY if config.purpose.strip() == "demo" else mapping.priority
            expected_priorities = _priority_search_order(base_priority)
            run_cfg = RunConfig(
                target_url=config.target_url,
                purpose=config.purpose,
                technique=mapping.technique,
                expected_rules=expected_rules,
            )

            for attempt in range(1, mapping.repeat_count + 1):
                retries_used = 0
                while True:
                    _wait_for_run_interval(
                        last_finished_at,
                        min_interval_seconds=config.min_interval_seconds,
                        now_fn=clock,
                        sleep_fn=sleeper,
                    )

                    exec_result = execute_gotestwaf(
                        run_cfg,
                        allowed_target=config.allowed_target,
                        blocklist_empty=True,
                        rate=config.rate,
                        last_finished_at=last_finished_at,
                        now_fn=clock,
                        min_interval_seconds=config.min_interval_seconds,
                        execution_mode=config.execution_mode,
                        docker_image=config.docker_image,
                        binary_path=config.binary_path,
                        skip_waf_block_check=config.skip_waf_block_check,
                        test_set=mapping.test_set or None,
                        test_case=mapping.test_case or None,
                        skip_prechecks=True,
                        command_runner=command_runner,
                    )
                    last_finished_at = exec_result.ended_at

                    # G-18 명세("실행 한 번에 검증 데이터 한 줄"): 공격 직후 즉시 1줄을 기록해
                    # 로그가 늦게 도착해 뒤늦게 뜬 알림이 G-21에서 오탐·미판정으로 빠지지 않게 한다.
                    gt_payload = build_ground_truth_payload(
                        config=run_cfg,
                        source_ip=config.source_ip,
                        started_at=exec_result.started_at,
                        ended_at=exec_result.ended_at,
                    )
                    try:
                        gt_resp = post_ground_truth(
                            endpoint_url=config.resolved_ground_truth_url(),
                            token=config.token,
                            payload=gt_payload,
                            timeout=config.http_timeout_seconds,
                            sender=ground_truth_sender,
                        )
                    except GroundTruthPostError as exc:
                        raise GroundTruthPostError(
                            f"{exc} | [수동 기록용(10분 이내 등록)] "
                            f"technique={gt_payload['technique']}, purpose={gt_payload['purpose']}, "
                            f"target={gt_payload['target']}, expected_rules={gt_payload['expected_rules']}, "
                            f"started_at={gt_payload['started_at']}, ended_at={gt_payload['ended_at']}"
                        ) from exc
                    gt_id = str(gt_resp["id"]) if isinstance(gt_resp, dict) and "id" in gt_resp else None

                    waf_events = _poll_waf_events(
                        fetch_events,
                        source_ip=config.source_ip,
                        started_at=exec_result.started_at,
                        ended_at=exec_result.ended_at,
                        expected_action=expected_action,
                        log_wait_seconds=config.log_wait_seconds,
                        poll_interval_seconds=config.poll_interval_seconds,
                        now_fn=clock,
                        sleep_fn=sleeper,
                    )

                    if not waf_events:
                        if retries_used < config.max_undelivered_retries:
                            retries_used += 1
                            continue
                        outcome = TrialOutcome(
                            technique=mapping.technique,
                            attempt=attempt,
                            expected_rules=tuple(expected_rules),
                            started_at=exec_result.started_at,
                            ended_at=exec_result.ended_at,
                            waf_allow_delivered=False,
                            matched_rule_ids=(),
                            status=STATUS_UNDELIVERED,
                            retries_used=retries_used,
                            ground_truth_id=gt_id,
                            reason=f"AWS WAF {expected_action} 로그 미도달 확인(재시험 한도 초과)",
                        )
                        trials.append(outcome)
                        if on_trial_complete is not None:
                            on_trial_complete(outcome)
                        break

                    matched_alerts, observed_rules = _poll_expected_alerts(
                        fetch_alerts,
                        source_ip=config.source_ip,
                        expected_rules=expected_rules,
                        expected_priorities=expected_priorities,
                        started_at=exec_result.started_at,
                        ended_at=exec_result.ended_at,
                        alert_wait_seconds=config.alert_wait_seconds,
                        poll_interval_seconds=config.poll_interval_seconds,
                        now_fn=clock,
                        sleep_fn=sleeper,
                    )

                    if matched_alerts:
                        outcome = TrialOutcome(
                            technique=mapping.technique,
                            attempt=attempt,
                            expected_rules=tuple(expected_rules),
                            started_at=exec_result.started_at,
                            ended_at=exec_result.ended_at,
                            waf_allow_delivered=True,
                            matched_rule_ids=tuple(sorted(observed_rules)),
                            status=STATUS_DETECTED,
                            retries_used=retries_used,
                            ground_truth_id=gt_id,
                            reason=f"WAF {expected_action} 로그 및 기대 규칙 알림 확인",
                        )
                    else:
                        # WAF에 도달했으나 기대 규칙이 탐지되지 않은 경우는 재시험하지 않고 미탐으로 기록한다.
                        outcome = TrialOutcome(
                            technique=mapping.technique,
                            attempt=attempt,
                            expected_rules=tuple(expected_rules),
                            started_at=exec_result.started_at,
                            ended_at=exec_result.ended_at,
                            waf_allow_delivered=True,
                            matched_rule_ids=tuple(sorted(observed_rules)),
                            status=STATUS_MISSED,
                            retries_used=retries_used,
                            ground_truth_id=gt_id,
                            reason=f"WAF 도달 후 미탐: 기대 규칙 {expected_rules} 미일치 (관측: {sorted(observed_rules)})",
                        )
                    trials.append(outcome)
                    if on_trial_complete is not None:
                        on_trial_complete(outcome)
                    break
    except (ExecutionError, GroundTruthPostError, IntegrationQueryError) as exc:
        if trials:
            setattr(
                exc,
                "partial_report",
                IntegrationReport(
                    purpose=config.purpose,
                    target_url=config.target_url,
                    source_ip=config.source_ip,
                    trials=tuple(trials),
                    skipped_techniques=skipped_techniques,
                ),
            )
        raise

    return IntegrationReport(
        purpose=config.purpose,
        target_url=config.target_url,
        source_ip=config.source_ip,
        trials=tuple(trials),
        skipped_techniques=skipped_techniques,
    )
