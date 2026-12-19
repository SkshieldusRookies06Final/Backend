"""담당 스토리(G-17, G-18, G-23, G-25 R-103/R-104) 공통 pytest 픽스처."""

from __future__ import annotations

from pathlib import Path
import pytest


@pytest.fixture(scope="session")
def fixtures_dir() -> Path:
    """테스트 견본 데이터 디렉터리 경로를 반환한다."""
    return Path(__file__).parent / "fixtures"
