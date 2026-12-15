"""G23b-T-004 유실 대조 스크립트 단위 테스트 통합 실행 및 결과 리포트 러너.

사용 예시:
    # Backend/collect/collector-agent 폴더에서 실행
    python tests/run_g23b_t004_tests.py
    python tests/run_g23b_t004_tests.py -k duplicate
    python tests/run_g23b_t004_tests.py --json

    # Backend 루트에서 실행
    python collect/collector-agent/tests/run_g23b_t004_tests.py
"""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass
import inspect
import json
from pathlib import Path
import sys
import time
from typing import Any, Sequence

import pytest


TESTS_DIR = Path(__file__).resolve().parent
PACKAGE_ROOT = TESTS_DIR.parent
SRC_DIR = PACKAGE_ROOT / "src"

TASK_ID = "G23b-T-004"
TASK_LABEL = "[G23b-T-004] 유실 대조 스크립트"
TEST_FILE_GLOB = "test_g23b_t004_*.py"


@dataclass
class TestRecord:
    """개별 테스트 실행 결과 레코드."""

    task_id: str
    file: str
    name: str
    description: str
    status: str
    duration_ms: float
    detail: str = ""


def _ensure_sys_paths() -> None:
    """패키지 설치 없이도 collector_agent와 공용 helpers를 import할 수 있게 경로를 추가한다."""
    for path in (TESTS_DIR, SRC_DIR):
        resolved = str(path)
        if path.exists() and resolved not in sys.path:
            sys.path.insert(0, resolved)


def _extract_description(item: Any) -> str:
    """테스트 함수 docstring의 첫 줄을 설명으로 추출한다."""
    obj = getattr(item, "obj", None)
    doc = inspect.getdoc(obj) if obj is not None else None
    if doc:
        for line in doc.splitlines():
            stripped = line.strip()
            if stripped:
                return stripped
    return "(설명 없음)"


def _extract_skip_reason(report: Any) -> str:
    longrepr = getattr(report, "longrepr", None)
    if isinstance(longrepr, tuple) and len(longrepr) >= 3:
        reason = str(longrepr[2]).strip()
        if reason.startswith("Skipped:"):
            reason = reason[len("Skipped:"):].strip()
        return reason
    return ""


def _extract_failure_summary(report: Any) -> str:
    longreprtext = getattr(report, "longreprtext", "")
    if not longreprtext:
        return ""
    lines = [line.strip() for line in str(longreprtext).splitlines() if line.strip()]
    for line in reversed(lines):
        if line.startswith("E "):
            return line[2:].strip()
    return lines[-1] if lines else ""


class TaskTestReportPlugin:
    """pytest 훅으로 G23b-T-004 테스트 내용과 실행 결과를 수집한다."""

    def __init__(self, package_root: Path) -> None:
        self.package_root = package_root
        self._meta: dict[str, dict[str, str]] = {}
        self._records: dict[str, TestRecord] = {}
        self._order: list[str] = []

    def pytest_collection_modifyitems(self, items: list[Any]) -> None:
        for item in items:
            item_path = Path(str(item.path)).resolve()
            try:
                rel_path = item_path.relative_to(self.package_root).as_posix()
            except ValueError:
                rel_path = item_path.as_posix()
            self._meta[item.nodeid] = {
                "task_id": TASK_ID,
                "file": rel_path,
                "name": item.name,
                "description": _extract_description(item),
            }
            self._order.append(item.nodeid)

    def pytest_runtest_logreport(self, report: Any) -> None:
        nodeid = report.nodeid
        meta = self._meta.get(nodeid)
        if meta is None:
            return

        duration_ms = round(float(getattr(report, "duration", 0.0)) * 1000.0, 2)

        if report.when == "setup":
            if report.skipped:
                self._records[nodeid] = TestRecord(
                    **meta,
                    status="SKIP",
                    duration_ms=duration_ms,
                    detail=_extract_skip_reason(report),
                )
            elif report.failed:
                self._records[nodeid] = TestRecord(
                    **meta,
                    status="ERROR",
                    duration_ms=duration_ms,
                    detail=_extract_failure_summary(report),
                )
        elif report.when == "call":
            if report.passed:
                status = "PASS"
                detail = ""
            elif report.skipped:
                status = "SKIP"
                detail = _extract_skip_reason(report)
            else:
                status = "FAIL"
                detail = _extract_failure_summary(report)
            self._records[nodeid] = TestRecord(
                **meta,
                status=status,
                duration_ms=duration_ms,
                detail=detail,
            )
        elif report.when == "teardown" and report.failed:
            prev = self._records.get(nodeid)
            detail = _extract_failure_summary(report)
            if prev is None or prev.status == "PASS":
                self._records[nodeid] = TestRecord(
                    **meta,
                    status="ERROR",
                    duration_ms=duration_ms,
                    detail=f"teardown 오류: {detail}",
                )

    @property
    def records(self) -> list[TestRecord]:
        return [self._records[nid] for nid in self._order if nid in self._records]


def format_text_report(records: list[TestRecord], total_seconds: float) -> str:
    """G23b-T-004 테스트 내용 및 결과 리포트 문자열을 생성한다."""
    counts = {"PASS": 0, "FAIL": 0, "SKIP": 0, "ERROR": 0}
    for rec in records:
        counts[rec.status] = counts.get(rec.status, 0) + 1

    lines: list[str] = [
        "=" * 92,
        f"{TASK_LABEL} 테스트 실행 결과 리포트",
        "=" * 92,
        (
            f"총 {len(records)}건 | "
            f"PASS: {counts['PASS']} | "
            f"FAIL: {counts['FAIL']} | "
            f"SKIP: {counts['SKIP']} | "
            f"ERROR: {counts['ERROR']} | "
            f"소요: {total_seconds:.2f}s"
        ),
        "-" * 92,
    ]

    for idx, rec in enumerate(records, start=1):
        badge = f"[{rec.status:<5}]"
        extra = f"사유: {rec.detail}" if rec.detail else f"{rec.duration_ms:.1f}ms"
        lines.append(f"  {idx:02d}. {badge} {rec.name} ({extra})")
        lines.append(f"      내용 : {rec.description}")
        lines.append(f"      파일 : {rec.file}")

    lines.append("=" * 92)
    return "\n".join(lines)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=f"{TASK_LABEL} 단위 테스트 통합 실행 및 결과 리포트 출력"
    )
    parser.add_argument("-k", dest="keyword", type=str, help="pytest -k 표현식 필터")
    parser.add_argument("--json", action="store_true", help="JSON 형식으로 결과 출력")
    parser.add_argument("--report", type=Path, help="리포트 결과를 지정 파일로 저장")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")

    args = _build_parser().parse_args(argv)
    _ensure_sys_paths()

    test_files = sorted(TESTS_DIR.glob(TEST_FILE_GLOB))
    if not test_files:
        print(f"실행할 테스트 파일({TEST_FILE_GLOB})이 없습니다.", file=sys.stderr)
        return 2

    pytest_args = [
        "-p",
        "no:terminal",
        "-c",
        str(PACKAGE_ROOT / "pyproject.toml"),
        "--rootdir",
        str(PACKAGE_ROOT),
        *[str(f) for f in test_files],
    ]
    if args.keyword:
        pytest_args.extend(["-k", args.keyword])

    plugin = TaskTestReportPlugin(PACKAGE_ROOT)
    started = time.perf_counter()
    pytest_exit = pytest.main(pytest_args, plugins=[plugin])
    elapsed = time.perf_counter() - started

    records = plugin.records
    failed_count = sum(1 for r in records if r.status in ("FAIL", "ERROR"))

    if args.json:
        payload = {
            "task_id": TASK_ID,
            "summary": {
                "total": len(records),
                "passed": sum(1 for r in records if r.status == "PASS"),
                "failed": sum(1 for r in records if r.status == "FAIL"),
                "skipped": sum(1 for r in records if r.status == "SKIP"),
                "error": sum(1 for r in records if r.status == "ERROR"),
                "elapsed_seconds": round(elapsed, 4),
            },
            "tests": [asdict(r) for r in records],
        }
        output = json.dumps(payload, ensure_ascii=False, indent=2)
    else:
        output = format_text_report(records, elapsed)

    print(output)
    if args.report:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(output, encoding="utf-8")

    if failed_count > 0 or pytest_exit not in (0, 5):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
