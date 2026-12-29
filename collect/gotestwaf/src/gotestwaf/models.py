"""G18-T-005: 통합시험의 설정·결과·기본값과 여러 모듈이 함께 쓰는 타입.

다른 통합시험 모듈(matching·soc_api·readiness·integration)이 이 모듈을 부른다. 거꾸로 부르지 않는다.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
import json
from typing import Any, Callable

from gotestwaf.ground_truth import _format_utc_iso
from gotestwaf.runner import GOTESTWAF_DOCKER_IMAGE, MIN_RUN_INTERVAL_SECONDS, RateLimitConfig

DEFAULT_LOG_WAIT_SECONDS = 90.0
DEFAULT_ALERT_WAIT_SECONDS = 60.0
DEFAULT_POLL_INTERVAL_SECONDS = 2.0
DEFAULT_MAX_UNDELIVERED_RETRIES = 0
DEFAULT_HTTP_TIMEOUT_SECONDS = 10.0
DEFAULT_BLOCKLIST_PROBE_COOLDOWN_SECONDS = 1.1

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
