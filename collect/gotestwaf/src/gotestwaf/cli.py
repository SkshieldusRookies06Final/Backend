"""G-18 GoTestWAF 클라우드 통합시험 CLI 엔트리포인트.

관제 대상 EC2에서 허가된 Juice Shop 앞 ALB를 대상으로 G18-T-005 통합시험을 실행한다.
예시:
    python -m gotestwaf.cli \\
      --target-url https://juice-alb.example.com \\
      --source-ip 198.51.100.42 \\
      --api-base-url https://soc-api.example.com \\
      --token "$ANALYST_TOKEN"
"""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import sys
from typing import Sequence

from gotestwaf.ground_truth import GroundTruthPostError
from gotestwaf.integration import run_cloud_integration_suite
from gotestwaf.mapping import MappingError
from gotestwaf.models import (
    DEFAULT_ALERT_WAIT_SECONDS,
    DEFAULT_LOG_WAIT_SECONDS,
    DEFAULT_MAX_UNDELIVERED_RETRIES,
    DEFAULT_POLL_INTERVAL_SECONDS,
    IntegrationConfig,
    IntegrationQueryError,
)
from gotestwaf.runner import (
    DEFAULT_RANDOM_DELAY_MS,
    DEFAULT_SEND_DELAY_MS,
    DEFAULT_WORKERS,
    GOTESTWAF_DOCKER_IMAGE,
    MIN_RUN_INTERVAL_SECONDS,
    ExecutionError,
    PreconditionError,
    RateLimitConfig,
)


def _parse_techniques(raw: str | None) -> tuple[str, ...] | None:
    if not raw or not raw.strip():
        return None
    items = tuple(part.strip() for part in raw.split(",") if part.strip())
    return items or None


def _default_skip_waf_block_check() -> bool:
    raw = os.environ.get("GOTESTWAF_SKIP_WAF_BLOCK_CHECK", "").strip().lower()
    if raw in ("0", "false", "no"):
        return False
    return True


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="gotestwaf-cli",
        description="G-18 GoTestWAF 0.5.11 클라우드 통합시험 실행기",
    )
    parser.add_argument(
        "--target-url",
        default=os.environ.get("GOTESTWAF_TARGET", ""),
        help="시험 대상 ALB URL (기본: 환경변수 GOTESTWAF_TARGET)",
    )
    parser.add_argument(
        "--allowed-target",
        default=os.environ.get("GOTESTWAF_ALLOWED_TARGET", os.environ.get("GOTESTWAF_TARGET", "")),
        help="허용된 ALB URL (기본: GOTESTWAF_ALLOWED_TARGET 또는 GOTESTWAF_TARGET)",
    )
    parser.add_argument(
        "--purpose",
        default=os.environ.get("GOTESTWAF_PURPOSE", ""),
        help="실행 용도 (dev | eval | demo, 필수)",
    )
    parser.add_argument(
        "--source-ip",
        default=os.environ.get("EC2_PUBLIC_IP", ""),
        help="관제 대상 EC2 공개 IP (기본: 환경변수 EC2_PUBLIC_IP)",
    )
    parser.add_argument(
        "--api-base-url",
        default=os.environ.get("API_BASE_URL", ""),
        help="SOC API 기본 URL (기본: 환경변수 API_BASE_URL)",
    )
    parser.add_argument(
        "--token",
        default=os.environ.get("ANALYST_TOKEN", ""),
        help="관제 요원 Bearer 토큰 (기본: 환경변수 ANALYST_TOKEN)",
    )
    parser.add_argument(
        "--execution-mode",
        choices=("docker", "binary"),
        default=os.environ.get("GOTESTWAF_EXECUTION_MODE", "docker"),
        help="GoTestWAF 실행 방식 (기본: docker)",
    )
    parser.add_argument(
        "--docker-image",
        default=os.environ.get("GOTESTWAF_DOCKER_IMAGE", GOTESTWAF_DOCKER_IMAGE),
        help=f"GoTestWAF Docker 이미지 (기본: {GOTESTWAF_DOCKER_IMAGE})",
    )
    parser.add_argument(
        "--binary-path",
        default=os.environ.get("GOTESTWAF_BINARY_PATH", "gotestwaf"),
        help="GoTestWAF 바이너리 경로 (execution-mode=binary일 때 사용)",
    )
    parser.add_argument(
        "--send-delay-ms",
        type=int,
        default=DEFAULT_SEND_DELAY_MS,
        help=f"GoTestWAF --sendDelay(ms) (기본: {DEFAULT_SEND_DELAY_MS})",
    )
    parser.add_argument(
        "--random-delay-ms",
        type=int,
        default=DEFAULT_RANDOM_DELAY_MS,
        help=f"GoTestWAF --randomDelay(ms) (기본: {DEFAULT_RANDOM_DELAY_MS})",
    )
    parser.add_argument(
        "--workers",
        type=int,
        default=DEFAULT_WORKERS,
        help=f"GoTestWAF --workers (기본: {DEFAULT_WORKERS})",
    )
    parser.add_argument(
        "--skip-waf-block-check",
        dest="skip_waf_block_check",
        action="store_true",
        default=_default_skip_waf_block_check(),
        help="GoTestWAF --skipWAFBlockCheck 옵션 사용 (기본: 켜짐, Count 모드 AWS WAF 대응)",
    )
    parser.add_argument(
        "--no-skip-waf-block-check",
        dest="skip_waf_block_check",
        action="store_false",
        help="GoTestWAF --skipWAFBlockCheck 옵션을 끔",
    )
    parser.add_argument(
        "--blocklist-not-empty",
        action="store_true",
        help="AWS WAF 차단 목록이 비어 있지 않음을 표시(eval 실행 즉시 차단)",
    )
    parser.add_argument(
        "--blocklist-check-url",
        default=os.environ.get("GOTESTWAF_BLOCKLIST_CHECK_URL", ""),
        help="차단 IP 목록 조회 API URL (선택, eval 실행 전 공백 확인용)",
    )
    parser.add_argument(
        "--techniques",
        default=os.environ.get("GOTESTWAF_TECHNIQUES", ""),
        help="실행할 기법 쉼표 목록 (미지정 시 GoTestWAF 0.5.11 지원 필수 기법 자동 선택)",
    )
    parser.add_argument(
        "--min-interval-seconds",
        type=int,
        default=MIN_RUN_INTERVAL_SECONDS,
        help=f"이전 종료~다음 시작 최소 간격(초) (기본: {MIN_RUN_INTERVAL_SECONDS})",
    )
    parser.add_argument(
        "--log-wait-seconds",
        type=float,
        default=DEFAULT_LOG_WAIT_SECONDS,
        help=f"AWS WAF allow 로그 대기 시간(초) (기본: {DEFAULT_LOG_WAIT_SECONDS})",
    )
    parser.add_argument(
        "--alert-wait-seconds",
        type=float,
        default=DEFAULT_ALERT_WAIT_SECONDS,
        help=f"알림 도달 대기 시간(초) (기본: {DEFAULT_ALERT_WAIT_SECONDS})",
    )
    parser.add_argument(
        "--poll-interval-seconds",
        type=float,
        default=DEFAULT_POLL_INTERVAL_SECONDS,
        help=f"조회 폴링 간격(초) (기본: {DEFAULT_POLL_INTERVAL_SECONDS})",
    )
    parser.add_argument(
        "--max-undelivered-retries",
        type=int,
        default=DEFAULT_MAX_UNDELIVERED_RETRIES,
        help=f"WAF 미도달 확인 시 최대 재시험 횟수 (기본: {DEFAULT_MAX_UNDELIVERED_RETRIES})",
    )
    parser.add_argument(
        "--output",
        default="",
        help="시험 결과 및 미탐 기록 JSON 출력 파일 경로 (선택)",
    )
    return parser


def config_from_args(args: argparse.Namespace) -> IntegrationConfig:
    return IntegrationConfig(
        target_url=args.target_url,
        allowed_target=args.allowed_target,
        source_ip=args.source_ip,
        api_base_url=args.api_base_url,
        token=args.token,
        purpose=args.purpose,
        blocklist_empty=False if args.blocklist_not_empty else None,
        blocklist_check_url=(args.blocklist_check_url or "").strip() or None,
        rate=RateLimitConfig(
            send_delay_ms=args.send_delay_ms,
            random_delay_ms=args.random_delay_ms,
            workers=args.workers,
        ),
        execution_mode=args.execution_mode,
        docker_image=args.docker_image,
        binary_path=args.binary_path,
        skip_waf_block_check=args.skip_waf_block_check,
        min_interval_seconds=args.min_interval_seconds,
        log_wait_seconds=args.log_wait_seconds,
        alert_wait_seconds=args.alert_wait_seconds,
        poll_interval_seconds=args.poll_interval_seconds,
        max_undelivered_retries=args.max_undelivered_retries,
        techniques=_parse_techniques(args.techniques),
    )


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    cfg = config_from_args(args)

    try:
        report = run_cloud_integration_suite(cfg)
    except (PreconditionError, MappingError) as exc:
        print(f"[사전검사/설정 오류] {exc}", file=sys.stderr)
        return 2
    except (ExecutionError, GroundTruthPostError, IntegrationQueryError) as exc:
        partial_report = getattr(exc, "partial_report", None)
        if partial_report is not None:
            rendered_partial = partial_report.to_json()
            if args.output:
                Path(args.output).write_text(rendered_partial, encoding="utf-8")
                print(
                    f"[부분 결과 저장] 완료된 {partial_report.total_count}건을 {args.output}에 저장했습니다.",
                    file=sys.stderr,
                )
            else:
                print(rendered_partial)
        print(f"[통합시험 실행 오류] {exc}", file=sys.stderr)
        return 1

    rendered = report.to_json()
    if args.output:
        Path(args.output).write_text(rendered, encoding="utf-8")
    print(rendered)
    return 0 if report.passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
