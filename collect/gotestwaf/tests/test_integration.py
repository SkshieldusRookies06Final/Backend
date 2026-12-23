"""G18-T-005: GoTestWAF 클라우드 통합시험 오케스트레이터·실행 어댑터·CLI 단위 테스트."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from typing import Any

import pytest

from gotestwaf.cli import build_parser, config_from_args, main as cli_main
from gotestwaf.integration import (
    STATUS_DETECTED,
    STATUS_MISSED,
    STATUS_UNDELIVERED,
    IntegrationConfig,
    IntegrationQueryError,
    extract_matched_rule_ids,
    find_matching_alerts,
    find_matching_waf_allow_events,
    make_http_alerts_fetcher,
    make_http_events_fetcher,
    run_cloud_integration_suite,
)
from gotestwaf.runner import (
    GOTESTWAF_DOCKER_IMAGE,
    MIN_RUN_INTERVAL_SECONDS,
    PreconditionError,
    RateLimitConfig,
    RunConfig,
    build_execution_command,
)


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
        rate=RateLimitConfig(send_delay_ms=550, random_delay_ms=100, workers=1),
        execution_mode="docker",
        log_wait_seconds=30.0,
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
        return 0, "ok", ""

    def fake_gt_sender(url: str, headers: dict[str, str], body: bytes, timeout: float) -> tuple[int, str]:
        row = json.loads(body.decode("utf-8"))
        gt_rows.append(row)
        occurred = row["ended_at"]
        events_store.append(
            {
                "source_type": "aws_waf",
                "src_ip": row["target"],
                "action": "allow",
                "@timestamp": occurred,
            }
        )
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
    assert alerts_fn("198.51.100.42", start, end) == [{"id": "1"}]
    assert "source_type=aws_waf" in captured[0][0]
    # G-08 요청 표에 없는 쿼리(action·start·end)를 보내면 400이다.
    assert "from=2026-12-23" in captured[0][0] and "to=2026-12-23" in captured[0][0]
    assert "action=" not in captured[0][0] and "start=" not in captured[0][0]
    assert captured[0][1]["Authorization"] == "Bearer tok-1"
    assert "src_ip=198.51.100.42" in captured[1][0]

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
