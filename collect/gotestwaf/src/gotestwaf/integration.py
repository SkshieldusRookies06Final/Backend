"""G18-T-005: 허가된 대상 ALB 대상 필수 공격 3회 통합시험 및 WAF allow 로그·알림 대조 모듈.

전체 순서만 맡는다: 공격 전 점검(readiness) → 공격(runner) → 검증 데이터 기록(ground_truth)
→ WAF 로그·알림 조회(soc_api)와 비교(matching) → 결과(models).
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import time
from typing import Any, Callable

from gotestwaf.ground_truth import GroundTruthPostError, build_ground_truth_payload, post_ground_truth
from gotestwaf.mapping import TechniqueMapping, TechniqueRuleMap, load_technique_map, resolve_expected_rules
from gotestwaf.matching import find_matching_alerts, find_matching_waf_events
from gotestwaf.models import (
    STATUS_DETECTED,
    STATUS_MISSED,
    STATUS_UNDELIVERED,
    AlertsFetcher,
    BlocklistChecker,
    EventsFetcher,
    GroundTruthSender,
    HttpGetter,
    HttpHeadProbe,
    IntegrationConfig,
    IntegrationQueryError,
    IntegrationReport,
    TrialOutcome,
)
from gotestwaf.readiness import _validate_integration_readiness
from gotestwaf.runner import (
    CommandRunner,
    ExecutionError,
    PreconditionError,
    RunConfig,
    _to_utc,
    execute_gotestwaf,
)
from gotestwaf.soc_api import (
    _call_alerts_fetcher,
    _fetcher_accepts_priorities,
    _priority_search_order,
    make_http_alerts_fetcher,
    make_http_events_fetcher,
)

DEMO_R010_PRIORITY = "P2"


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
