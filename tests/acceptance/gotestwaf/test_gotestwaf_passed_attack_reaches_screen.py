"""G18-T-005 인수조건: 통과된 웹 공격의 WAF allow 로그 및 알림 도달 확인.

실행 모드:
1. 기본(로컬/CI): G-17a 필수 18개 공격 기법 × 3회(총 54회) 통합시험 계약, allow 로그·matched_rules 대조,
   미도달 재시험 및 도달 후 미탐 실패 기록을 결정적 파이프라인 시뮬레이션으로 검증한다.
2. 클라우드 E2E(`GOTESTWAF_CLOUD_E2E=1`): 관제 대상 EC2에서 실제 허가된 ALB, AWS WAF,
   `POST /ground-truth`, `GET /events`, `GET /alerts`를 호출해 실환경 통과를 검증한다.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
import os
from typing import Any

from gotestwaf.integration import run_cloud_integration_suite
from gotestwaf.models import STATUS_DETECTED, STATUS_MISSED, IntegrationConfig
from gotestwaf.runner import GOTESTWAF_DOCKER_IMAGE, MIN_RUN_INTERVAL_SECONDS, RateLimitConfig


class _DeterministicClock:
    def __init__(self, start: datetime) -> None:
        self.current = start

    def now(self) -> datetime:
        return self.current

    def advance(self, seconds: float) -> None:
        self.current += timedelta(seconds=seconds)

    def sleep(self, seconds: float) -> None:
        self.advance(seconds)


def _run_cloud_e2e_mode() -> None:
    target_url = os.environ["GOTESTWAF_TARGET"].strip()
    allowed_target = os.environ.get("GOTESTWAF_ALLOWED_TARGET", target_url).strip()
    source_ip = os.environ["EC2_PUBLIC_IP"].strip()
    api_base_url = os.environ["API_BASE_URL"].strip()
    token = os.environ["ANALYST_TOKEN"].strip()
    raw_techniques = os.environ.get("GOTESTWAF_TECHNIQUES", "").strip()
    techniques = tuple(t.strip() for t in raw_techniques.split(",") if t.strip()) or None

    cfg = IntegrationConfig(
        target_url=target_url,
        allowed_target=allowed_target,
        source_ip=source_ip,
        api_base_url=api_base_url,
        token=token,
        purpose=os.environ.get("GOTESTWAF_PURPOSE", "eval").strip(),
        execution_mode=os.environ.get("GOTESTWAF_EXECUTION_MODE", "docker").strip(),
        skip_waf_block_check=os.environ.get("GOTESTWAF_SKIP_WAF_BLOCK_CHECK", "true").lower() not in ("0", "false", "no"),
        techniques=techniques,
    )
    report = run_cloud_integration_suite(cfg)
    assert report.passed, f"클라우드 통합시험 실패(미탐={report.missed_count}, 미도달={report.undelivered_count}): {report.to_json()}"


def test_gotestwaf_passed_attack_reaches_screen() -> None:
    """G18-T-005: 필수 공격 기법별 3회 시험 후 WAF allow 로그·matched_rules 알림 및 미탐 기록 확인."""
    if os.environ.get("GOTESTWAF_CLOUD_E2E", "").strip() == "1":
        _run_cloud_e2e_mode()
        return

    # 1) 필수 18개 공격 기법 × 3회(총 54회) 전체 파이프라인 통과 검증
    clock = _DeterministicClock(datetime(2026, 12, 23, 0, 0, 0, tzinfo=timezone.utc))
    ec2_public_ip = "198.51.100.42"
    events_log: list[dict[str, Any]] = []
    alerts_log: list[dict[str, Any]] = []
    gt_records: list[dict[str, Any]] = []
    commands: list[list[str]] = []

    def sim_runner(cmd: list[str]) -> tuple[int, str, str]:
        commands.append(cmd)
        clock.advance(6)
        event_ts = clock.now().isoformat().replace("+00:00", "Z")
        events_log.append(
            {
                "source_type": "aws_waf",
                "src_ip": ec2_public_ip,
                "action": "allow",
                "@timestamp": event_ts,
            }
        )
        return 0, "gotestwaf completed", ""

    def sim_gt_sender(url: str, headers: dict[str, str], body: bytes, timeout: float) -> tuple[int, str]:
        row = json.loads(body.decode("utf-8"))
        gt_records.append(row)
        event_ts = row["ended_at"]
        alerts_log.append(
            {
                "rule_id": row["expected_rules"][0],
                "matched_rules": [
                    {"rule_id": rule_id, "priority": "P2", "group": {"src_ip": row["target"]}}
                    for rule_id in row["expected_rules"]
                ],
                "group": {"src_ip": row["target"]},
                "occurred_at": event_ts,
            }
        )
        return 201, json.dumps({"id": f"gt-{len(gt_records)}"})

    base_cfg = IntegrationConfig(
        target_url="https://juice-alb.example.internal",
        allowed_target="https://juice-alb.example.internal",
        source_ip=ec2_public_ip,
        api_base_url="https://soc-api.example.internal",
        token="analyst-token",
        purpose="eval",
        blocklist_empty=True,
        rate=RateLimitConfig(send_delay_ms=1000, random_delay_ms=100, workers=1),
        execution_mode="docker",
        poll_interval_seconds=0.0,
    )

    report = run_cloud_integration_suite(
        base_cfg,
        command_runner=sim_runner,
        ground_truth_sender=sim_gt_sender,
        events_fetcher=lambda ip, s, e: list(events_log),
        alerts_fetcher=lambda ip, s, e: list(alerts_log),
        now_fn=clock.now,
        sleep_fn=clock.sleep,
    )

    assert report.passed is True
    assert report.total_count == 54  # G-17a 필수 18개 기법 × 3회
    assert report.detected_count == 54
    assert report.missed_count == 0
    assert report.undelivered_count == 0
    assert len(gt_records) == 54
    assert all(cmd[:4] == ["docker", "run", "--rm", GOTESTWAF_DOCKER_IMAGE] for cmd in commands)
    assert all(t.waf_allow_delivered and t.status == STATUS_DETECTED for t in report.trials)
    for prev, curr in zip(report.trials, report.trials[1:]):
        assert (curr.started_at - prev.ended_at).total_seconds() > MIN_RUN_INTERVAL_SECONDS

    # 2) WAF allow 로그는 도달했으나 기대 규칙이 matched_rules에 없으면 미탐으로 기록하고 실패해야 한다.
    miss_clock = _DeterministicClock(datetime(2026, 12, 23, 6, 0, 0, tzinfo=timezone.utc))
    miss_runs = 0

    def miss_runner(cmd: list[str]) -> tuple[int, str, str]:
        nonlocal miss_runs
        miss_runs += 1
        miss_clock.advance(3)
        return 0, "ok", ""

    miss_report = run_cloud_integration_suite(
        IntegrationConfig(
            target_url="https://juice-alb.example.internal",
            allowed_target="https://juice-alb.example.internal",
            source_ip=ec2_public_ip,
            api_base_url="https://soc-api.example.internal",
            token="analyst-token",
            purpose="eval",
            blocklist_empty=True,
            techniques=("sqli",),
            poll_interval_seconds=0.0,
        ),
        command_runner=miss_runner,
        ground_truth_sender=lambda u, h, b, t: (201, '{"id": "gt-miss"}'),
        events_fetcher=lambda ip, s, e: [
            {"source_type": "aws_waf", "src_ip": ip, "action": "allow", "@timestamp": s.isoformat()}
        ],
        alerts_fetcher=lambda ip, s, e: [],
        now_fn=miss_clock.now,
        sleep_fn=miss_clock.sleep,
    )

    assert miss_report.passed is False
    assert miss_runs == 3  # 도달 후 미탐은 재시험하지 않는다.
    assert miss_report.missed_count == 3
    assert all(t.waf_allow_delivered and t.status == STATUS_MISSED for t in miss_report.trials)
