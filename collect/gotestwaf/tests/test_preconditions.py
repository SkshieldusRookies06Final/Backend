"""G18-T-001: GoTestWAF 실행 사전검사 단위 테스트."""

from __future__ import annotations

import pytest

from gotestwaf.runner import PreconditionError, RunConfig, validate_preconditions

ALLOWED_TARGET = "https://alb.example.internal"


def _make_config(
    target_url: str = ALLOWED_TARGET,
    purpose: str = "eval",
) -> RunConfig:
    return RunConfig(
        target_url=target_url,
        purpose=purpose,
        technique="sqli",
        expected_rules=["R-001"],
    )


@pytest.mark.parametrize(
    ("target_url", "purpose", "blocklist_empty"),
    [
        (ALLOWED_TARGET, "eval", True),
        ("HTTPS://ALB.EXAMPLE.INTERNAL/", "eval", True),
        (ALLOWED_TARGET, "dev", False),
        (ALLOWED_TARGET, "demo", False),
    ],
)
def test_validate_preconditions_allows_valid_configs(
    target_url: str,
    purpose: str,
    blocklist_empty: bool,
) -> None:
    """허용 대상, 유효 용도, 평가용 차단 목록 공백 조건을 만족하면 통과한다."""
    validate_preconditions(_make_config(target_url=target_url, purpose=purpose), ALLOWED_TARGET, blocklist_empty)


@pytest.mark.parametrize(
    "bad_target",
    [
        "https://other-alb.example.internal",
        "http://alb.example.internal",
        "https://alb.example.internal/extra",
        "",
        "   ",
    ],
)
def test_validate_preconditions_refuses_other_or_empty_target(bad_target: str) -> None:
    """지정 ALB 외 대상이나 빈 대상 URL은 거부한다."""
    with pytest.raises(PreconditionError):
        validate_preconditions(_make_config(target_url=bad_target), ALLOWED_TARGET, True)


def test_validate_preconditions_refuses_empty_allowed_target() -> None:
    """허용 대상 설정값이 비어 있으면 실행을 거부한다."""
    with pytest.raises(PreconditionError):
        validate_preconditions(_make_config(), "   ", True)


@pytest.mark.parametrize("bad_purpose", ["", "   ", "prod", "test"])
def test_validate_preconditions_refuses_missing_or_invalid_purpose(bad_purpose: str) -> None:
    """필수 용도 인자가 없거나 허용되지 않은 값이면 거부한다."""
    with pytest.raises(PreconditionError):
        validate_preconditions(_make_config(purpose=bad_purpose), ALLOWED_TARGET, True)


def test_validate_preconditions_refuses_eval_when_blocklist_not_empty() -> None:
    """평가용(eval) 실행 전 WAF 차단 목록이 비어 있지 않으면 거부한다."""
    with pytest.raises(PreconditionError):
        validate_preconditions(_make_config(purpose="eval"), ALLOWED_TARGET, False)
