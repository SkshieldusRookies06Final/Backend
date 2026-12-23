"""G18-T-005: 허가된 대상 ALB 대상 필수 공격 3회 통합시험 및 WAF allow 로그·알림 대조 모듈."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import json
import time
from typing import Any, Callable
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

from gotestwaf.ground_truth import _format_utc_iso, build_ground_truth_payload, post_ground_truth
from gotestwaf.mapping import TechniqueMapping, TechniqueRuleMap, load_technique_map, resolve_expected_rules
from gotestwaf.runner import (
    GOTESTWAF_DOCKER_IMAGE,
    MIN_RUN_INTERVAL_SECONDS,
    CommandRunner,
    PreconditionError,
    RateLimitConfig,
    RunConfig,
    _to_utc,
    execute_gotestwaf,
)

DEFAULT_LOG_WAIT_SECONDS = 30.0
DEFAULT_ALERT_WAIT_SECONDS = 60.0
DEFAULT_POLL_INTERVAL_SECONDS = 2.0
DEFAULT_MAX_UNDELIVERED_RETRIES = 1
DEFAULT_HTTP_TIMEOUT_SECONDS = 10.0

STATUS_DETECTED = "detected"
STATUS_MISSED = "missed"
STATUS_UNDELIVERED = "undelivered"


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
    blocklist_empty: bool = True
    rate: RateLimitConfig = field(default_factory=RateLimitConfig)
    execution_mode: str = "docker"
    docker_image: str = GOTESTWAF_DOCKER_IMAGE
    binary_path: str = "gotestwaf"
    skip_waf_block_check: bool = False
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

    def resolved_events_url(self) -> str:
        return (self.events_endpoint or f"{self.api_base_url.rstrip('/')}/events").strip()

    def resolved_alerts_url(self) -> str:
        return (self.alerts_endpoint or f"{self.api_base_url.rstrip('/')}/alerts").strip()

    def resolved_ground_truth_url(self) -> str:
        return (self.ground_truth_endpoint or f"{self.api_base_url.rstrip('/')}/ground-truth").strip()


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
AlertsFetcher = Callable[[str, datetime, datetime], list[dict[str, Any]]]
HttpGetter = Callable[[str, dict[str, str], float], tuple[int, str]]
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


def find_matching_waf_allow_events(
    events: list[dict[str, Any]],
    *,
    source_ip: str,
    started_at: datetime,
    ended_at: datetime,
    log_wait_seconds: float = DEFAULT_LOG_WAIT_SECONDS,
) -> list[dict[str, Any]]:
    """이번 실행 구간 내 해당 출발지의 AWS WAF allow 이벤트만 걸러 반환한다."""
    start_utc = _to_utc(started_at)
    upper_utc = _to_utc(ended_at) + timedelta(seconds=max(0.0, log_wait_seconds))
    expected_ip = source_ip.strip()

    matched: list[dict[str, Any]] = []
    for event in events:
        if str(event.get("source_type", "")).strip() != "aws_waf":
            continue
        if str(event.get("action", "")).strip() != "allow":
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
    except URLError as exc:
        raise IntegrationQueryError(f"API 연결 실패({url}): {exc.reason}") from exc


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


def make_http_alerts_fetcher(
    endpoint_url: str,
    token: str,
    *,
    timeout: float = DEFAULT_HTTP_TIMEOUT_SECONDS,
    getter: HttpGetter | None = None,
) -> AlertsFetcher:
    """GET /alerts 엔드포인트에서 알림 목록을 조회하는 기본 fetcher를 만든다."""
    get_fn = getter or _default_http_get
    base_url = endpoint_url.strip()
    headers = {"Authorization": f"Bearer {token.strip()}", "Accept": "application/json"}

    def _fetch(source_ip: str, started_at: datetime, upper_bound: datetime) -> list[dict[str, Any]]:
        query = urlencode(
            {
                "src_ip": source_ip.strip(),
                "start": _format_utc_iso(started_at),
                "end": _format_utc_iso(upper_bound),
            }
        )
        url = f"{base_url}?{query}"
        status, body = get_fn(url, headers, timeout)
        if status != 200:
            raise IntegrationQueryError(f"알림 조회 실패(status={status}): {body}")
        try:
            parsed = json.loads(body) if body.strip() else []
        except json.JSONDecodeError as exc:
            raise IntegrationQueryError(f"알림 응답 JSON 파싱 실패: {exc}") from exc
        return _extract_items(parsed, ("items", "alerts", "data", "content"))

    return _fetch


def _select_target_mappings(
    rule_map: TechniqueRuleMap,
    requested_techniques: tuple[str, ...] | None,
) -> list[TechniqueMapping]:
    if not requested_techniques:
        return rule_map.required_mappings()
    return [rule_map.get(name) for name in requested_techniques]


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


def _poll_waf_allow_events(
    fetcher: EventsFetcher,
    *,
    source_ip: str,
    started_at: datetime,
    ended_at: datetime,
    log_wait_seconds: float,
    poll_interval_seconds: float,
    now_fn: Callable[[], datetime],
    sleep_fn: Callable[[float], None],
) -> list[dict[str, Any]]:
    deadline = _to_utc(ended_at) + timedelta(seconds=max(0.0, log_wait_seconds))
    while True:
        raw_events = fetcher(source_ip, _to_utc(started_at), deadline)
        matched = find_matching_waf_allow_events(
            raw_events,
            source_ip=source_ip,
            started_at=started_at,
            ended_at=ended_at,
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
    started_at: datetime,
    ended_at: datetime,
    alert_wait_seconds: float,
    poll_interval_seconds: float,
    now_fn: Callable[[], datetime],
    sleep_fn: Callable[[float], None],
) -> tuple[list[dict[str, Any]], set[str]]:
    deadline = _to_utc(ended_at) + timedelta(seconds=max(0.0, alert_wait_seconds))
    observed_all: set[str] = set()
    while True:
        raw_alerts = fetcher(source_ip, _to_utc(started_at), deadline)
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
) -> IntegrationReport:
    """G18-T-005: 필수 공격 기법별 3회 시험, 검증데이터 기록, allow 로그·알림 대조를 수행한다.

    - 이전 시험 종료~다음 시작 120초 초과 간격을 매 실행(재시험 포함)마다 강제한다.
    - WAF allow 로그 미도달 확인 시에만 max_undelivered_retries 한도 내에서 재시험한다.
    - WAF allow 로그는 도달했으나 기대 규칙 알림이 없으면 재시험하지 않고 미탐(missed)으로 기록한다.
    """
    if config.max_undelivered_retries < 0:
        raise PreconditionError(f"max_undelivered_retries는 0 이상이어야 합니다: {config.max_undelivered_retries}")

    loaded_map = rule_map or load_technique_map()
    target_mappings = _select_target_mappings(loaded_map, config.techniques)
    if not target_mappings:
        raise PreconditionError("실행할 필수 공격 기법이 비어 있습니다.")

    # 실제로 GoTestWAF를 부를 때만 본다. 공격을 하나라도 보내기 전에 멈춘다.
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

    trials: list[TrialOutcome] = []
    last_finished_at: datetime | None = None

    for mapping in target_mappings:
        expected_rules = resolve_expected_rules(mapping.technique, config.purpose, loaded_map)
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
                    blocklist_empty=config.blocklist_empty,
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

                gt_payload = build_ground_truth_payload(
                    config=run_cfg,
                    source_ip=config.source_ip,
                    started_at=exec_result.started_at,
                    ended_at=exec_result.ended_at,
                )
                gt_resp = post_ground_truth(
                    endpoint_url=config.resolved_ground_truth_url(),
                    token=config.token,
                    payload=gt_payload,
                    timeout=config.http_timeout_seconds,
                    sender=ground_truth_sender,
                )
                gt_id = str(gt_resp["id"]) if isinstance(gt_resp, dict) and "id" in gt_resp else None

                allow_events = _poll_waf_allow_events(
                    fetch_events,
                    source_ip=config.source_ip,
                    started_at=exec_result.started_at,
                    ended_at=exec_result.ended_at,
                    log_wait_seconds=config.log_wait_seconds,
                    poll_interval_seconds=config.poll_interval_seconds,
                    now_fn=clock,
                    sleep_fn=sleeper,
                )

                if not allow_events:
                    if retries_used < config.max_undelivered_retries:
                        retries_used += 1
                        continue
                    trials.append(
                        TrialOutcome(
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
                            reason="AWS WAF allow 로그 미도달 확인(재시험 한도 초과)",
                        )
                    )
                    break

                matched_alerts, observed_rules = _poll_expected_alerts(
                    fetch_alerts,
                    source_ip=config.source_ip,
                    expected_rules=expected_rules,
                    started_at=exec_result.started_at,
                    ended_at=exec_result.ended_at,
                    alert_wait_seconds=config.alert_wait_seconds,
                    poll_interval_seconds=config.poll_interval_seconds,
                    now_fn=clock,
                    sleep_fn=sleeper,
                )

                if matched_alerts:
                    trials.append(
                        TrialOutcome(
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
                            reason="WAF allow 로그 및 기대 규칙 알림 확인",
                        )
                    )
                else:
                    # WAF에 도달했으나 기대 규칙이 탐지되지 않은 경우는 재시험하지 않고 미탐으로 기록한다.
                    trials.append(
                        TrialOutcome(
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
                    )
                break

    return IntegrationReport(
        purpose=config.purpose,
        target_url=config.target_url,
        source_ip=config.source_ip,
        trials=tuple(trials),
    )
