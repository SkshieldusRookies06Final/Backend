"""G18-T-005: 공격을 보내기 전에 설정·차단 목록·API 준비 상태를 점검하는 모듈."""

from __future__ import annotations

from datetime import datetime, timedelta
import json
import time
from typing import Callable

from gotestwaf.ground_truth import GroundTruthPostError, _default_http_post
from gotestwaf.mapping import TechniqueMapping
from gotestwaf.models import (
    DEFAULT_BLOCKLIST_PROBE_COOLDOWN_SECONDS,
    AlertsFetcher,
    BlocklistChecker,
    EventsFetcher,
    GroundTruthSender,
    HttpGetter,
    HttpHeadProbe,
    IntegrationConfig,
)
from gotestwaf.runner import (
    CommandRunner,
    PreconditionError,
    RunConfig,
    _to_utc,
    validate_preconditions,
    validate_rate_limit,
)
from gotestwaf.soc_api import _call_alerts_fetcher, _default_http_get, _default_http_head, _extract_items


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
