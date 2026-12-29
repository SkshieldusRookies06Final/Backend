"""G18-T-005: GoTestWAF 클라우드 통합시험 오케스트레이터·실행 어댑터·CLI 단위 테스트."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from typing import Any

import pytest

from gotestwaf.cli import build_parser, config_from_args, main as cli_main
from gotestwaf.ground_truth import GroundTruthPostError
from gotestwaf.integration import _select_target_mappings, run_cloud_integration_suite
from gotestwaf.mapping import load_technique_map
from gotestwaf.matching import (
    extract_matched_rule_ids,
    find_matching_alerts,
    find_matching_waf_allow_events,
    find_matching_waf_events,
)
from gotestwaf.models import (
    DEFAULT_BLOCKLIST_PROBE_COOLDOWN_SECONDS,
    DEFAULT_LOG_WAIT_SECONDS,
    DEFAULT_MAX_UNDELIVERED_RETRIES,
    STATUS_DETECTED,
    STATUS_MISSED,
    STATUS_UNDELIVERED,
    IntegrationConfig,
    IntegrationQueryError,
)
from gotestwaf.runner import (
    GOTESTWAF_DOCKER_IMAGE,
    MIN_RUN_INTERVAL_SECONDS,
    PreconditionError,
    RateLimitConfig,
    RunConfig,
    build_execution_command,
)
from gotestwaf.soc_api import make_http_alerts_fetcher, make_http_events_fetcher


class FakeClock:
    """테스트에서 120초 초과 간격과 실행 경과 시간을 결정적으로 제어하는 가상 시계."""

    def __init__(self, start: datetime) -> None:
        self.current = start
        self.slept_seconds: list[float] = []

    def now(self) -> datetime:
        return self.current

    def advance(self, seconds: float) -> None:
        self.current += timedelta(seconds=seconds)

    def sleep(self, seconds: float) -> None:
        self.slept_seconds.append(seconds)
        self.advance(seconds)


def _base_config(techniques: tuple[str, ...] | None = None) -> IntegrationConfig:
    return IntegrationConfig(
        target_url="https://juice-alb.example.internal",
        allowed_target="https://juice-alb.example.internal",
        source_ip="198.51.100.42",
        api_base_url="https://soc-api.example.internal",
        token="analyst-jwt-token",
        purpose="eval",
        blocklist_empty=True,
        rate=RateLimitConfig(send_delay_ms=1000, random_delay_ms=100, workers=1),
        execution_mode="docker",
        log_wait_seconds=90.0,
        alert_wait_seconds=60.0,
        poll_interval_seconds=0.0,
        max_undelivered_retries=1,
        techniques=techniques,
    )


def test_build_execution_command_supports_docker_default_and_binary_option() -> None:
    """기본 모드는 Docker(wallarm/gotestwaf:0.5.11)이고 binary 옵션과 잘못된 모드를 구분한다."""
    cfg = RunConfig(
        target_url="https://juice-alb.example.internal",
        purpose="eval",
        technique="sqli",
        expected_rules=["R-006"],
    )

    docker_cmd = build_execution_command(cfg, skip_waf_block_check=True)
    assert docker_cmd[:4] == ["docker", "run", "--rm", GOTESTWAF_DOCKER_IMAGE]
    assert "--skipWAFBlockCheck" in docker_cmd
    assert "--reportFormat" in docker_cmd and "none" in docker_cmd
    assert "--noEmailReport" in docker_cmd

    binary_cmd = build_execution_command(cfg, execution_mode="binary", binary_path="/usr/local/bin/gotestwaf")
    assert binary_cmd[0] == "/usr/local/bin/gotestwaf"
    assert "--url" in binary_cmd

    with pytest.raises(PreconditionError):
        build_execution_command(cfg, execution_mode="invalid-mode")


def test_extract_matched_rule_ids_handles_spec_objects_and_strings() -> None:
    """02-3_Alert.md의 matched_rules 객체 배열과 문자열 배열 모두에서 규칙 ID를 추출한다."""
    spec_alert = {
        "rule_id": "R-009",
        "matched_rules": [
            {"rule_id": "R-009", "priority": "P1", "group": {"src_ip": "198.51.100.42"}},
            {"rule_id": "R-006", "priority": "P2", "group": {"src_ip": "198.51.100.42"}},
        ],
    }
    assert extract_matched_rule_ids(spec_alert) == {"R-009", "R-006"}
    assert extract_matched_rule_ids({"matched_rules": ["R-007"]}) == {"R-007"}
    assert extract_matched_rule_ids({"rule_id": "R-006"}) == set()


def test_run_cloud_integration_suite_executes_all_18_required_techniques_3_times() -> None:
    """G-17a 확정 기준 18개 필수 기법 × 3회(총 54회)가 120초 초과 간격으로 모두 통과한다."""
    clock = FakeClock(datetime(2026, 12, 23, 1, 0, 0, tzinfo=timezone.utc))
    executed_commands: list[list[str]] = []
    gt_rows: list[dict[str, Any]] = []
    events_store: list[dict[str, Any]] = []
    alerts_store: list[dict[str, Any]] = []

    def fake_runner(command: list[str]) -> tuple[int, str, str]:
        executed_commands.append(command)
        clock.advance(5)
        occurred = clock.now().isoformat().replace("+00:00", "Z")
        events_store.append(
            {
                "source_type": "aws_waf",
                "src_ip": "198.51.100.42",
                "action": "allow",
                "@timestamp": occurred,
            }
        )
        return 0, "ok", ""

    def fake_gt_sender(url: str, headers: dict[str, str], body: bytes, timeout: float) -> tuple[int, str]:
        row = json.loads(body.decode("utf-8"))
        gt_rows.append(row)
        occurred = row["ended_at"]
        alerts_store.append(
            {
                "rule_id": row["expected_rules"][0],
                "matched_rules": [
                    {"rule_id": r, "priority": "P2", "group": {"src_ip": row["target"]}}
                    for r in row["expected_rules"]
                ],
                "group": {"src_ip": row["target"]},
                "occurred_at": occurred,
            }
        )
        return 201, json.dumps({"id": f"gt-{len(gt_rows)}"})

    report = run_cloud_integration_suite(
        _base_config(techniques=None),
        command_runner=fake_runner,
        ground_truth_sender=fake_gt_sender,
        events_fetcher=lambda src_ip, start, end: list(events_store),
        alerts_fetcher=lambda src_ip, start, end: list(alerts_store),
        now_fn=clock.now,
        sleep_fn=clock.sleep,
    )

    assert report.passed is True
    assert report.total_count == 54
    assert report.detected_count == 54
    assert report.missed_count == 0
    assert report.undelivered_count == 0
    assert len(executed_commands) == 54
    assert len(gt_rows) == 54
    assert all(cmd[:4] == ["docker", "run", "--rm", GOTESTWAF_DOCKER_IMAGE] for cmd in executed_commands)

    # 모든 연속 시험 사이 간격이 120초를 초과했는지 확인한다.
    for prev, curr in zip(report.trials, report.trials[1:]):
        gap = (curr.started_at - prev.ended_at).total_seconds()
        assert gap > MIN_RUN_INTERVAL_SECONDS


def test_retries_only_when_waf_allow_event_is_undelivered() -> None:
    """WAF allow 로그 미도달 확인 시에만 재시험하고, 재시험 도달 시 통과 처리한다."""
    clock = FakeClock(datetime(2026, 12, 23, 2, 0, 0, tzinfo=timezone.utc))
    run_calls = 0

    def fake_runner(command: list[str]) -> tuple[int, str, str]:
        nonlocal run_calls
        run_calls += 1
        clock.advance(4)
        return 0, "ok", ""

    def fake_gt_sender(url: str, headers: dict[str, str], body: bytes, timeout: float) -> tuple[int, str]:
        return 201, json.dumps({"id": f"gt-{run_calls}"})

    def fake_events(src_ip: str, start: datetime, end: datetime) -> list[dict[str, Any]]:
        # 첫 번째 실행만 미도달(빈 목록), 재시험(2번째 호출)부터 도달
        if run_calls == 1:
            return []
        return [{"source_type": "aws_waf", "src_ip": src_ip, "action": "allow", "@timestamp": start.isoformat()}]

    def fake_alerts(src_ip: str, start: datetime, end: datetime) -> list[dict[str, Any]]:
        return [
            {
                "rule_id": "R-006",
                "matched_rules": [{"rule_id": "R-006", "priority": "P2", "group": {"src_ip": src_ip}}],
                "occurred_at": start.isoformat(),
            }
        ]

    report = run_cloud_integration_suite(
        _base_config(techniques=("sqli",)),
        command_runner=fake_runner,
        ground_truth_sender=fake_gt_sender,
        events_fetcher=fake_events,
        alerts_fetcher=fake_alerts,
        now_fn=clock.now,
        sleep_fn=clock.sleep,
    )

    assert report.passed is True
    assert report.total_count == 3
    # 1회차 1회 재시험 + 2·3회차 정상 실행 = 총 4회 실행
    assert run_calls == 4
    assert report.trials[0].status == STATUS_DETECTED
    assert report.trials[0].retries_used == 1
    assert report.trials[1].retries_used == 0


def test_records_missed_without_retrying_when_waf_reached_but_alert_missing() -> None:
    """WAF allow 로그에 도달했으나 기대 규칙 알림이 없으면 재시험하지 않고 미탐으로 기록한다."""
    clock = FakeClock(datetime(2026, 12, 23, 3, 0, 0, tzinfo=timezone.utc))
    run_calls = 0

    def fake_runner(command: list[str]) -> tuple[int, str, str]:
        nonlocal run_calls
        run_calls += 1
        clock.advance(4)
        return 0, "ok", ""

    def fake_gt_sender(url: str, headers: dict[str, str], body: bytes, timeout: float) -> tuple[int, str]:
        return 201, json.dumps({"id": f"gt-{run_calls}"})

    def fake_events(src_ip: str, start: datetime, end: datetime) -> list[dict[str, Any]]:
        return [{"source_type": "aws_waf", "src_ip": src_ip, "action": "allow", "@timestamp": start.isoformat()}]

    def fake_alerts(src_ip: str, start: datetime, end: datetime) -> list[dict[str, Any]]:
        # 2회차만 기대 규칙(R-007)이 빠지고 다른 규칙(R-019)만 울린 미탐 상황
        if run_calls == 2:
            return [
                {
                    "rule_id": "R-019",
                    "matched_rules": [{"rule_id": "R-019", "priority": "P3", "group": {"src_ip": src_ip}}],
                    "occurred_at": start.isoformat(),
                }
            ]
        return [
            {
                "rule_id": "R-007",
                "matched_rules": [{"rule_id": "R-007", "priority": "P2", "group": {"src_ip": src_ip}}],
                "occurred_at": start.isoformat(),
            }
        ]

    report = run_cloud_integration_suite(
        _base_config(techniques=("xss",)),
        command_runner=fake_runner,
        ground_truth_sender=fake_gt_sender,
        events_fetcher=fake_events,
        alerts_fetcher=fake_alerts,
        now_fn=clock.now,
        sleep_fn=clock.sleep,
    )

    assert report.passed is False
    # 미탐은 재시험하지 않으므로 정확히 3회만 실행된다.
    assert run_calls == 3
    assert report.detected_count == 2
    assert report.missed_count == 1
    assert report.undelivered_count == 0
    missed = report.missed_trials[0]
    assert missed.status == STATUS_MISSED
    assert missed.waf_allow_delivered is True
    assert missed.retries_used == 0
    assert missed.attempt == 2
    assert missed.matched_rule_ids == ("R-019",)
    assert len(report.to_dict()["missed_records"]) == 1


def test_records_undelivered_when_retries_exhausted() -> None:
    """WAF 미도달이 재시험 한도를 넘기면 undelivered 실패로 기록한다."""
    clock = FakeClock(datetime(2026, 12, 23, 4, 0, 0, tzinfo=timezone.utc))
    run_calls = 0

    def fake_runner(command: list[str]) -> tuple[int, str, str]:
        nonlocal run_calls
        run_calls += 1
        clock.advance(2)
        return 0, "ok", ""

    report = run_cloud_integration_suite(
        _base_config(techniques=("sqli",)),
        command_runner=fake_runner,
        ground_truth_sender=lambda u, h, b, t: (201, '{"id": "gt"}'),
        events_fetcher=lambda src_ip, start, end: [],
        alerts_fetcher=lambda src_ip, start, end: [],
        now_fn=clock.now,
        sleep_fn=clock.sleep,
    )

    assert report.passed is False
    # 3회차 × (초기 1회 + 재시험 1회) = 총 6회 실행
    assert run_calls == 6
    assert report.undelivered_count == 3
    assert all(t.status == STATUS_UNDELIVERED and t.retries_used == 1 for t in report.trials)


def test_ignores_alerts_and_events_from_previous_run_or_other_ip() -> None:
    """앞선 실행 시각의 알림이나 다른 출발지 IP·deny 로그는 이번 실행 매칭에서 제외한다."""
    started = datetime(2026, 12, 23, 5, 10, 0, tzinfo=timezone.utc)
    ended = datetime(2026, 12, 23, 5, 10, 10, tzinfo=timezone.utc)

    events = [
        {"source_type": "aws_waf", "src_ip": "198.51.100.42", "action": "allow", "@timestamp": "2026-12-23T05:09:59Z"},
        {"source_type": "aws_waf", "src_ip": "198.51.100.42", "action": "deny", "@timestamp": "2026-12-23T05:10:05Z"},
        {"source_type": "aws_waf", "src_ip": "203.0.113.99", "action": "allow", "@timestamp": "2026-12-23T05:10:05Z"},
        {"source_type": "web", "src_ip": "198.51.100.42", "action": "allow", "@timestamp": "2026-12-23T05:10:05Z"},
    ]
    assert find_matching_waf_allow_events(events, source_ip="198.51.100.42", started_at=started, ended_at=ended) == []

    alerts = [
        {
            "rule_id": "R-006",
            "matched_rules": [{"rule_id": "R-006", "priority": "P2", "group": {"src_ip": "198.51.100.42"}}],
            "occurred_at": "2026-12-23T05:09:59Z",  # 이전 실행 알림
        },
        {
            "rule_id": "R-006",
            "matched_rules": [{"rule_id": "R-006", "priority": "P2", "group": {"src_ip": "203.0.113.99"}}],
            "occurred_at": "2026-12-23T05:10:05Z",  # 다른 출발지
        },
    ]
    matched, observed = find_matching_alerts(
        alerts,
        source_ip="198.51.100.42",
        expected_rules=["R-006"],
        started_at=started,
        ended_at=ended,
    )
    assert matched == []
    assert observed == set()


def test_http_fetchers_build_authenticated_queries_and_handle_errors() -> None:
    """GET /events·GET /alerts fetcher가 Bearer 헤더와 쿼리를 전달하고 오류 시 예외를 발생시킨다."""
    captured: list[tuple[str, dict[str, str]]] = []
    start = datetime(2026, 12, 23, 6, 0, 0, tzinfo=timezone.utc)
    end = datetime(2026, 12, 23, 6, 1, 0, tzinfo=timezone.utc)

    def ok_getter(url: str, headers: dict[str, str], timeout: float) -> tuple[int, str]:
        captured.append((url, headers))
        return 200, json.dumps({"items": [{"id": "1"}]})

    events_fn = make_http_events_fetcher("https://soc.internal/events", "tok-1", getter=ok_getter)
    alerts_fn = make_http_alerts_fetcher("https://soc.internal/alerts", "tok-1", getter=ok_getter)

    assert events_fn("198.51.100.42", start, end) == [{"id": "1"}]
    assert alerts_fn("198.51.100.42", start, end, priorities=("P2",)) == [{"id": "1"}]
    assert "source_type=aws_waf" in captured[0][0]
    # G-08 요청 표에 없는 쿼리(action·start·end)를 보내면 400이다.
    assert "from=2026-12-23" in captured[0][0] and "to=2026-12-23" in captured[0][0]
    assert "action=" not in captured[0][0] and "start=" not in captured[0][0]
    assert captured[0][1]["Authorization"] == "Bearer tok-1"
    # G-07 GET /alerts는 status와 priority만 공식 지원하고 src_ip·start·end는 무시한다.
    assert "priority=P2" in captured[1][0]
    assert "status=NEW" in captured[1][0]
    assert "src_ip=" not in captured[1][0] and "start=" not in captured[1][0] and "end=" not in captured[1][0]

    bad_events_fn = make_http_events_fetcher("https://soc.internal/events", "tok-1", getter=lambda u, h, t: (500, "err"))
    with pytest.raises(IntegrationQueryError):
        bad_events_fn("198.51.100.42", start, end)


def test_cli_parses_options_and_returns_exit_2_on_precondition_failure() -> None:
    """CLI가 옵션 파싱 및 허용되지 않은 대상 주소에 대한 종료 코드 2를 반환한다."""
    parser = build_parser()
    args = parser.parse_args(
        [
            "--target-url",
            "https://juice-alb.example.internal",
            "--allowed-target",
            "https://juice-alb.example.internal",
            "--source-ip",
            "198.51.100.42",
            "--api-base-url",
            "https://soc-api.example.internal",
            "--token",
            "tok",
            "--techniques",
            "sqli,xss",
        ]
    )
    cfg = config_from_args(args)
    assert cfg.execution_mode == "docker"
    assert cfg.techniques == ("sqli", "xss")

    exit_code = cli_main(
        [
            "--target-url",
            "https://evil.example.com",
            "--allowed-target",
            "https://juice-alb.example.internal",
            "--source-ip",
            "198.51.100.42",
            "--api-base-url",
            "https://soc-api.example.internal",
            "--token",
            "tok",
            "--techniques",
            "sqli",
        ]
    )
    assert exit_code == 2


def test_real_execution_rejects_technique_without_gotestwaf_case() -> None:
    """GoTestWAF에 맞는 시험이 없는 기법은 공격을 보내기 전에 거절한다."""
    cfg = IntegrationConfig(
        target_url="http://juice.example.internal",
        allowed_target="http://juice.example.internal",
        source_ip="198.51.100.42",
        api_base_url="http://soc.example.internal/api",
        token="tok",
        purpose="dev",
        execution_mode="binary",
        binary_path="/nonexistent/gotestwaf",
        techniques=("sqli", "rfi"),
    )
    with pytest.raises(PreconditionError, match="rfi"):
        run_cloud_integration_suite(cfg)


def test_command_uses_gotestwaf_case_and_skips_unpaced_prechecks() -> None:
    """기법 이름이 아니라 GoTestWAF의 시험 묶음·시험 이름을 넘기고, 지연 없는 사전 요청을 끈다."""
    cfg = RunConfig(target_url="http://juice.example.internal", purpose="dev", technique="sqli", expected_rules=["R-006"])
    cmd = build_execution_command(cfg, test_set="community", test_case="community-sqli", skip_prechecks=True)
    assert cmd[cmd.index("--testSet") + 1] == "community"
    assert cmd[cmd.index("--testCase") + 1] == "community-sqli"
    assert {"--skipWAFIdentification", "--skipGraphQLCheck", "--skipGRPCCheck"} <= set(cmd)


def test_issue1_fails_before_attack_when_token_ip_or_ground_truth_api_not_ready() -> None:
    """#1: 토큰·출발지 IP 누락 또는 POST /ground-truth 404 시 공격을 0회 보내고 중단한다."""
    run_calls = 0

    def should_not_run(command: list[str]) -> tuple[int, str, str]:
        nonlocal run_calls
        run_calls += 1
        return 0, "ok", ""

    # 1) 토큰 누락
    cfg_no_token = IntegrationConfig(
        target_url="https://juice-alb.example.internal",
        allowed_target="https://juice-alb.example.internal",
        source_ip="198.51.100.42",
        api_base_url="https://soc-api.example.internal",
        token="",
        purpose="eval",
        blocklist_empty=True,
        techniques=("sqli",),
    )
    with pytest.raises(PreconditionError, match="토큰"):
        run_cloud_integration_suite(cfg_no_token, command_runner=should_not_run)

    # 2) 출발지 IP 누락
    cfg_no_ip = IntegrationConfig(
        target_url="https://juice-alb.example.internal",
        allowed_target="https://juice-alb.example.internal",
        source_ip="",
        api_base_url="https://soc-api.example.internal",
        token="tok",
        purpose="eval",
        blocklist_empty=True,
        techniques=("sqli",),
    )
    with pytest.raises(PreconditionError, match="출발지 IP"):
        run_cloud_integration_suite(cfg_no_ip, command_runner=should_not_run)

    # 3) 검증 데이터 API가 404인 경우 공격 전에 중단
    with pytest.raises(PreconditionError, match="404"):
        run_cloud_integration_suite(
            _base_config(techniques=("sqli",)),
            command_runner=should_not_run,
            ground_truth_probe=lambda u, h, b, t: (404, "Not Found"),
        )

    assert run_calls == 0


def test_issue1_preserves_partial_report_when_api_fails_mid_suite(tmp_path) -> None:
    """#1: 2회차 API 실패 시 1회차 완료 결과가 예외의 partial_report에 보존된다."""
    clock = FakeClock(datetime(2026, 12, 28, 1, 0, 0, tzinfo=timezone.utc))
    gt_calls = 0

    def fake_runner(cmd: list[str]) -> tuple[int, str, str]:
        clock.advance(4)
        return 0, "ok", ""

    def flaky_gt_sender(url: str, headers: dict[str, str], body: bytes, timeout: float) -> tuple[int, str]:
        nonlocal gt_calls
        gt_calls += 1
        if gt_calls == 2:
            return 503, "store down"
        return 201, '{"id": "gt-1"}'

    with pytest.raises(GroundTruthPostError) as exc_info:
        run_cloud_integration_suite(
            _base_config(techniques=("sqli",)),
            command_runner=fake_runner,
            ground_truth_sender=flaky_gt_sender,
            events_fetcher=lambda ip, s, e: [
                {"source_type": "aws_waf", "src_ip": ip, "action": "allow", "@timestamp": s.isoformat()}
            ],
            alerts_fetcher=lambda ip, s, e: [
                {
                    "rule_id": "R-006",
                    "matched_rules": [{"rule_id": "R-006", "priority": "P2", "group": {"src_ip": ip}}],
                    "occurred_at": s.isoformat(),
                }
            ],
            now_fn=clock.now,
            sleep_fn=clock.sleep,
        )

    partial = getattr(exc_info.value, "partial_report", None)
    assert partial is not None
    assert partial.total_count == 1
    assert partial.detected_count == 1
    # 실패한 이번 회차를 10분 이내 수동 기록할 수 있도록 기법·시작/종료 시각 등이 오류 메시지에 포함된다.
    err_msg = str(exc_info.value)
    assert "technique=sqli" in err_msg
    assert "purpose=eval" in err_msg
    assert "target=198.51.100.42" in err_msg
    assert "started_at=2026-12-28T" in err_msg
    assert "ended_at=2026-12-28T" in err_msg


def test_issue2_eval_actually_checks_blocklist_before_attack() -> None:
    """#2: CLI 기본값(blocklist_empty=None)에서 eval 실행 시 차단 목록을 실제 확인해 403·비공백이면 공격 0회로 거부한다."""
    parser = build_parser()
    args = parser.parse_args(
        [
            "--target-url",
            "https://juice-alb.example.internal",
            "--allowed-target",
            "https://juice-alb.example.internal",
            "--source-ip",
            "198.51.100.42",
            "--api-base-url",
            "https://soc-api.example.internal",
            "--token",
            "tok",
            "--purpose",
            "eval",
            "--techniques",
            "sqli",
        ]
    )
    cfg = config_from_args(args)
    assert cfg.blocklist_empty is None  # 옵션을 안 줬다고 True로 가정하지 않는다.

    run_calls = 0

    def should_not_run(cmd: list[str]) -> tuple[int, str, str]:
        nonlocal run_calls
        run_calls += 1
        return 0, "ok", ""

    # 1) 대상 ALB HEAD 프로브가 403을 반환하면 차단 중으로 판단해 거부
    with pytest.raises(PreconditionError, match="403"):
        run_cloud_integration_suite(
            cfg,
            command_runner=should_not_run,
            head_probe=lambda url, timeout: (403, "Forbidden"),
        )

    # 2) 차단 목록 조회 API가 비어 있지 않으면 거부
    cfg_with_api = IntegrationConfig(
        **{**cfg.__dict__, "blocklist_check_url": "https://soc-api.example.internal/blocklist"}
    )
    with pytest.raises(PreconditionError, match="비어 있지 않습니다"):
        run_cloud_integration_suite(
            cfg_with_api,
            command_runner=should_not_run,
            blocklist_getter=lambda url, headers, timeout: (200, '{"items": [{"ip": "198.51.100.42"}]}'),
        )

    assert run_calls == 0


def test_issue2_blocklist_head_probe_waits_over_1_second_before_attack() -> None:
    """#2 보완: 차단 확인 HEAD 프로브 직후 1초 넘게 대기한 뒤 GoTestWAF를 시작해 초당 3건 초과를 막는다."""
    clock = FakeClock(datetime(2026, 12, 28, 2, 30, 0, tzinfo=timezone.utc))
    probe_time: datetime | None = None
    first_attack_time: datetime | None = None

    def ok_head_probe(url: str, timeout: float) -> tuple[int, str]:
        nonlocal probe_time
        probe_time = clock.now()
        return 200, ""

    def fake_runner(cmd: list[str]) -> tuple[int, str, str]:
        nonlocal first_attack_time
        if first_attack_time is None:
            first_attack_time = clock.now()
        clock.advance(4)
        return 0, "ok", ""

    cfg = IntegrationConfig(
        target_url="https://juice-alb.example.internal",
        allowed_target="https://juice-alb.example.internal",
        source_ip="198.51.100.42",
        api_base_url="https://soc-api.example.internal",
        token="tok",
        purpose="eval",
        blocklist_empty=None,
        poll_interval_seconds=0.0,
        techniques=("sqli",),
    )

    report = run_cloud_integration_suite(
        cfg,
        command_runner=fake_runner,
        ground_truth_sender=lambda u, h, b, t: (201, '{"id": "gt"}'),
        events_fetcher=lambda ip, s, e: [
            {"source_type": "aws_waf", "src_ip": ip, "action": "allow", "@timestamp": s.isoformat()}
        ],
        alerts_fetcher=lambda ip, s, e: [
            {
                "rule_id": "R-006",
                "matched_rules": [{"rule_id": "R-006", "priority": "P2", "group": {"src_ip": ip}}],
                "occurred_at": s.isoformat(),
            }
        ],
        head_probe=ok_head_probe,
        now_fn=clock.now,
        sleep_fn=clock.sleep,
    )

    assert report.passed is True
    assert probe_time is not None and first_attack_time is not None
    assert (first_attack_time - probe_time).total_seconds() > 1.0
    assert clock.slept_seconds[0] >= DEFAULT_BLOCKLIST_PROBE_COOLDOWN_SECONDS


def test_issue3_demo_matches_deny_events_and_r010_without_retrying() -> None:
    """#3: demo 시연은 deny 로그를 정상 도달로 인식하고 R-010 알림으로 3회 모두 성공한다."""
    clock = FakeClock(datetime(2026, 12, 28, 2, 0, 0, tzinfo=timezone.utc))
    run_calls = 0
    gt_rows: list[dict[str, Any]] = []

    def fake_runner(cmd: list[str]) -> tuple[int, str, str]:
        nonlocal run_calls
        run_calls += 1
        clock.advance(4)
        return 0, "ok", ""

    def fake_gt_sender(url: str, headers: dict[str, str], body: bytes, timeout: float) -> tuple[int, str]:
        gt_rows.append(json.loads(body.decode("utf-8")))
        return 201, f'{{"id": "demo-{len(gt_rows)}"}}'

    demo_cfg = IntegrationConfig(
        target_url="https://juice-alb.example.internal",
        allowed_target="https://juice-alb.example.internal",
        source_ip="198.51.100.42",
        api_base_url="https://soc-api.example.internal",
        token="tok",
        purpose="demo",
        rate=RateLimitConfig(send_delay_ms=1000, random_delay_ms=100, workers=1),
        poll_interval_seconds=0.0,
        techniques=("sqli",),
    )

    report = run_cloud_integration_suite(
        demo_cfg,
        command_runner=fake_runner,
        ground_truth_sender=fake_gt_sender,
        events_fetcher=lambda ip, s, e: [
            {"source_type": "aws_waf", "src_ip": ip, "action": "deny", "@timestamp": s.isoformat()}
        ],
        alerts_fetcher=lambda ip, s, e: [
            {
                "rule_id": "R-010",
                "matched_rules": [{"rule_id": "R-010", "priority": "P2", "group": {"src_ip": ip}}],
                "occurred_at": s.isoformat(),
            }
        ],
        now_fn=clock.now,
        sleep_fn=clock.sleep,
    )

    assert report.passed is True
    assert run_calls == 3  # 재시험 없이 3회만 실행
    assert len(gt_rows) == 3
    assert all(row["purpose"] == "demo" and row["expected_rules"] == ["R-010"] for row in gt_rows)
    assert all(t.status == STATUS_DETECTED and t.retries_used == 0 for t in report.trials)


def test_issue4_handles_delayed_log_and_records_ground_truth_every_run() -> None:
    """#4 보완: 기본 대기 90초·자동 재시험 0회이며, 로그가 120초 늦어도 공격 3회마다 검증 데이터 3줄이 모두 남는다."""
    assert DEFAULT_LOG_WAIT_SECONDS >= 90.0
    assert DEFAULT_MAX_UNDELIVERED_RETRIES == 0

    # 1) 60초 늦게 도착한 로그를 재시험 없이 1회 도달로 처리
    clock = FakeClock(datetime(2026, 12, 28, 3, 0, 0, tzinfo=timezone.utc))
    run_calls = 0
    gt_calls = 0

    def fake_runner(cmd: list[str]) -> tuple[int, str, str]:
        nonlocal run_calls
        run_calls += 1
        clock.advance(5)
        return 0, "ok", ""

    def delayed_events(ip: str, start: datetime, end: datetime) -> list[dict[str, Any]]:
        if (clock.now() - start).total_seconds() < 65:
            return []
        return [{"source_type": "aws_waf", "src_ip": ip, "action": "allow", "@timestamp": start.isoformat()}]

    def count_gt(url: str, headers: dict[str, str], body: bytes, timeout: float) -> tuple[int, str]:
        nonlocal gt_calls
        gt_calls += 1
        return 201, f'{{"id": "gt-{gt_calls}"}}'

    cfg = IntegrationConfig(
        target_url="https://juice-alb.example.internal",
        allowed_target="https://juice-alb.example.internal",
        source_ip="198.51.100.42",
        api_base_url="https://soc-api.example.internal",
        token="tok",
        purpose="eval",
        blocklist_empty=True,
        poll_interval_seconds=10.0,
        techniques=("sqli",),
    )

    report = run_cloud_integration_suite(
        cfg,
        command_runner=fake_runner,
        ground_truth_sender=count_gt,
        events_fetcher=delayed_events,
        alerts_fetcher=lambda ip, s, e: [
            {
                "rule_id": "R-006",
                "matched_rules": [{"rule_id": "R-006", "priority": "P2", "group": {"src_ip": ip}}],
                "occurred_at": s.isoformat(),
            }
        ],
        now_fn=clock.now,
        sleep_fn=clock.sleep,
    )

    assert report.passed is True
    assert run_calls == 3
    assert gt_calls == 3

    # 2) 로그가 120초 늦어 90초 대기에서 미도달이 되어도 자동 재시험(기본 0) 없이 공격은 3회,
    #    검증 데이터는 실행 직후 즉시 기록되어 3줄이 모두 남는다.
    late_clock = FakeClock(datetime(2026, 12, 28, 4, 0, 0, tzinfo=timezone.utc))
    late_runs = 0
    late_gt_calls = 0

    def late_runner(cmd: list[str]) -> tuple[int, str, str]:
        nonlocal late_runs
        late_runs += 1
        late_clock.advance(4)
        return 0, "ok", ""

    def late_gt(url: str, headers: dict[str, str], body: bytes, timeout: float) -> tuple[int, str]:
        nonlocal late_gt_calls
        late_gt_calls += 1
        return 201, f'{{"id": "gt-late-{late_gt_calls}"}}'

    late_report = run_cloud_integration_suite(
        IntegrationConfig(
            target_url="https://juice-alb.example.internal",
            allowed_target="https://juice-alb.example.internal",
            source_ip="198.51.100.42",
            api_base_url="https://soc-api.example.internal",
            token="tok",
            purpose="eval",
            blocklist_empty=True,
            poll_interval_seconds=10.0,
            techniques=("sqli",),
        ),
        command_runner=late_runner,
        ground_truth_sender=late_gt,
        events_fetcher=lambda ip, s, e: [],
        alerts_fetcher=lambda ip, s, e: [],
        now_fn=late_clock.now,
        sleep_fn=late_clock.sleep,
    )

    assert late_report.passed is False
    assert late_runs == 3  # 기본 max_undelivered_retries=0이므로 6회로 불어나지 않음
    assert late_gt_calls == 3  # 공격이 나간 3회 모두 검증 데이터 3줄이 기록됨
    assert all(t.status == STATUS_UNDELIVERED and t.ground_truth_id is not None for t in late_report.trials)


def test_issue6_defaults_select_supported_techniques_and_enable_skip_waf_block_check() -> None:
    """#6: 기본 실행 시 GoTestWAF 지원 필수 기법 11개만 선택하고 --skip-waf-block-check를 기본 활성화한다."""
    loaded = load_technique_map()
    selected, skipped = _select_target_mappings(loaded, None, gotestwaf_only=True)
    assert len(selected) == 11
    assert all(m.test_case for m in selected)
    assert len(skipped) == 7
    assert "rfi" in skipped

    parser = build_parser()
    default_args = parser.parse_args(
        [
            "--target-url",
            "https://juice-alb.example.internal",
            "--allowed-target",
            "https://juice-alb.example.internal",
            "--source-ip",
            "198.51.100.42",
            "--api-base-url",
            "https://soc-api.example.internal",
            "--token",
            "tok",
            "--purpose",
            "eval",
        ]
    )
    default_cfg = config_from_args(default_args)
    assert default_cfg.skip_waf_block_check is True

    off_args = parser.parse_args(["--no-skip-waf-block-check"])
    assert config_from_args(off_args).skip_waf_block_check is False


def test_issue7_filters_alerts_by_priority_so_p1_backlog_does_not_hide_p2_alerts() -> None:
    """#7: P1 알림이 100건 적체되어도 sqli(P2) 조회 시 priority=P2 쿼리로 조회해 알림을 놓치지 않는다."""
    clock = FakeClock(datetime(2026, 12, 28, 5, 0, 0, tzinfo=timezone.utc))
    p1_backlog = [
        {
            "id": i,
            "rule_id": "R-011",
            "priority": "P1",
            "matched_rules": [{"rule_id": "R-011", "priority": "P1", "group": {"src_ip": "198.51.100.42"}}],
            "occurred_at": "2026-12-28T05:00:00Z",
        }
        for i in range(120)
    ]
    p2_alerts: list[dict[str, Any]] = []
    seen_alert_urls: list[str] = []

    def fake_runner(cmd: list[str]) -> tuple[int, str, str]:
        clock.advance(4)
        p2_alerts.append(
            {
                "id": 900 + len(p2_alerts),
                "rule_id": "R-006",
                "priority": "P2",
                "matched_rules": [{"rule_id": "R-006", "priority": "P2", "group": {"src_ip": "198.51.100.42"}}],
                "occurred_at": clock.now().isoformat().replace("+00:00", "Z"),
            }
        )
        return 0, "ok", ""

    def spec_compliant_alerts_api(url: str, headers: dict[str, str], timeout: float) -> tuple[int, str]:
        """G-07_AlertFeed.md 스펙: priority·status만 보고 P1→P2→P3 순 앞 100건만 반환."""
        seen_alert_urls.append(url)
        all_alerts = p1_backlog + p2_alerts
        if "priority=P2" in url:
            filtered = [a for a in all_alerts if a["priority"] == "P2"]
        elif "priority=P1" in url:
            filtered = [a for a in all_alerts if a["priority"] == "P1"]
        else:
            filtered = all_alerts
        return 200, json.dumps({"items": filtered[:100], "total": len(filtered)})

    alerts_fetcher = make_http_alerts_fetcher(
        "https://soc-api.example.internal/alerts",
        "analyst-jwt-token",
        getter=spec_compliant_alerts_api,
    )

    report = run_cloud_integration_suite(
        _base_config(techniques=("sqli",)),
        command_runner=fake_runner,
        ground_truth_sender=lambda u, h, b, t: (201, '{"id": "gt"}'),
        events_fetcher=lambda ip, s, e: [
            {"source_type": "aws_waf", "src_ip": ip, "action": "allow", "@timestamp": s.isoformat()}
        ],
        alerts_fetcher=alerts_fetcher,
        now_fn=clock.now,
        sleep_fn=clock.sleep,
    )

    assert report.passed is True
    assert report.detected_count == 3
    assert seen_alert_urls and all("priority=P2" in url for url in seen_alert_urls)
    assert all("src_ip=" not in url for url in seen_alert_urls)


def test_issue7_finds_p2_rule_merged_under_higher_p1_representative_alert() -> None:
    """#7 보완: R-006(P2)이 R-011(P1)과 함께 걸려 대표 priority=P1로 저장된 알림도 등급별 분리 조회로 찾는다."""
    clock = FakeClock(datetime(2026, 12, 28, 6, 0, 0, tzinfo=timezone.utc))
    merged_p1_alerts: list[dict[str, Any]] = []
    seen_urls: list[str] = []

    def fake_runner(cmd: list[str]) -> tuple[int, str, str]:
        clock.advance(4)
        merged_p1_alerts.append(
            {
                "id": 1000 + len(merged_p1_alerts),
                "rule_id": "R-011",
                "priority": "P1",
                "matched_rules": [
                    {"rule_id": "R-011", "priority": "P1", "group": {"src_ip": "198.51.100.42"}},
                    {"rule_id": "R-006", "priority": "P2", "group": {"src_ip": "198.51.100.42"}},
                ],
                "occurred_at": clock.now().isoformat().replace("+00:00", "Z"),
            }
        )
        return 0, "ok", ""

    def spec_alerts_api(url: str, headers: dict[str, str], timeout: float) -> tuple[int, str]:
        seen_urls.append(url)
        # priority=P1과 priority=P2를 한 번에 묶어 보내지 않아야 한다.
        assert not ("priority=P1" in url and "priority=P2" in url)
        if "priority=P1" in url:
            return 200, json.dumps({"items": merged_p1_alerts, "total": len(merged_p1_alerts)})
        return 200, json.dumps({"items": [], "total": 0})

    alerts_fetcher = make_http_alerts_fetcher(
        "https://soc-api.example.internal/alerts",
        "analyst-jwt-token",
        getter=spec_alerts_api,
    )

    report = run_cloud_integration_suite(
        _base_config(techniques=("sqli",)),
        command_runner=fake_runner,
        ground_truth_sender=lambda u, h, b, t: (201, '{"id": "gt"}'),
        events_fetcher=lambda ip, s, e: [
            {"source_type": "aws_waf", "src_ip": ip, "action": "allow", "@timestamp": s.isoformat()}
        ],
        alerts_fetcher=alerts_fetcher,
        now_fn=clock.now,
        sleep_fn=clock.sleep,
    )

    assert report.passed is True
    assert report.detected_count == 3
    # P2를 먼저 조회하고 못 찾으면 P1을 별도 조회한다.
    assert any("priority=P2" in u for u in seen_urls)
    assert any("priority=P1" in u for u in seen_urls)
