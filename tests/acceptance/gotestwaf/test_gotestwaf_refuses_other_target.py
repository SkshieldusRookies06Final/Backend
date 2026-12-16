"""G18-T-001 인수조건: 지정 ALB 외 대상 실행 거절 확인."""

from __future__ import annotations

import pytest

from gotestwaf.runner import PreconditionError, RunConfig, validate_preconditions


def test_gotestwaf_refuses_other_target() -> None:
    """G18-T-001: 지정 ALB 외 대상으로 실행 시 거절 확인."""
    config = RunConfig(
        target_url="https://unauthorized.example.com",
        purpose="eval",
        technique="sqli",
        expected_rules=["R-001"],
    )
    with pytest.raises(PreconditionError):
        validate_preconditions(
            config=config,
            allowed_target="https://juice-alb.example.internal",
            blocklist_empty=True,
        )
