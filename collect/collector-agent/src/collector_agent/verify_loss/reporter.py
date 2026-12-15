"""G23b-T-004: 유실 대조 결과 한국어 터미널 리포트 포맷 모듈.

매칭 단위 테스트: tests/test_g23b_t004_cli.py
"""

from __future__ import annotations

from collector_agent.verify_loss.models import LossCheckResult


def format_report(result: LossCheckResult) -> str:
    """터미널 출력용 한국어 유실 대조 요약 문자열을 만든다."""
    lines = [
        f"상태: {result.status.value} ({'통과' if result.passed else '실패'})",
        f"원본 수: {result.origin_count}",
        f"raw 레코드 수: {result.raw_record_count}",
        f"raw 고유 수: {result.raw_unique_count}",
        f"중복 수(재전송 건수): {result.duplicate_count}",
        f"최종 고유 수(|E ∪ D1 ∪ D2|): {result.final_unique_count}",
        f"확인 수(|O ∩ (E ∪ D1 ∪ D2)|): {result.verified_count}",
        f"미확인 수(|O - (E ∪ D1 ∪ D2)|): {result.unverified_count}",
        f"미확인 ID 목록: {', '.join(result.unverified_ids) if result.unverified_ids else '없음'}",
        f"조회 횟수: {result.attempts}회 (소요 {result.elapsed_seconds:.3f}s)",
    ]
    if result.failure_reason:
        lines.append(f"실패 사유: {result.failure_reason}")
    return "\n".join(lines)
