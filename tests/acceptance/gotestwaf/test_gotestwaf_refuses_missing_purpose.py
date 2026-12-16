"""G18-T-001 인수조건: 필수 용도 인자 누락 시 거절 확인."""

from __future__ import annotations

import pytest

from gotestwaf.runner import PreconditionError, RunConfig, validate_preconditions


def test_gotestwaf_refuses_missing_purpose() -> None:
    """G18-T-001: 필수 용도 인자 누락 시 거절 확인."""
    config = RunConfig(
        target_url="https://juice-alb.example.internal",
        purpose="",
        technique="sqli",
        expected_rules=["R-001"],
    )
    with pytest.raises(PreconditionError):
        validate_preconditions(
            config=config,
            allowed_target="https://juice-alb.example.internal",
            blocklist_empty=True,
        )
