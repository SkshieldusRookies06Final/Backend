"""G18-T-005: 받아 온 WAF 이벤트·알림 가운데 이번 실행의 것을 고르는 비교 함수."""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any

from gotestwaf.models import DEFAULT_ALERT_WAIT_SECONDS, DEFAULT_LOG_WAIT_SECONDS
from gotestwaf.runner import _to_utc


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
