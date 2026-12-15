"""G23b-T-004: 파일 로더 · 리포트 · 통합 실행 CLI 단위 테스트 (매칭 모듈: file_loader, reporter, runner)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from collector_agent.verify_loss.file_loader import load_event_ids_from_file
from collector_agent.verify_loss.id_matcher import evaluate_loss
from collector_agent.verify_loss.reporter import format_report
from collector_agent.verify_loss.runner import main as verify_loss_main, run_from_files
from helpers import make_ids


def test_g23b_t004_cli_json_and_text_output(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """CLI: JSON/NDJSON 파일 입력을 읽어 정상(0) 및 누락(1) 종료 코드와 보고서를 출력한다."""
    origin = make_ids("evt", 4)
    origin_file = tmp_path / "origin.json"
    raw_file = tmp_path / "raw.ndjson"
    es_file = tmp_path / "es.ndjson"
    dlq_pre_file = tmp_path / "dlq_pre.txt"
    dlq_post_file = tmp_path / "dlq_post.txt"

    origin_file.write_text(json.dumps(origin), encoding="utf-8")
    raw_file.write_text(
        "\n".join(json.dumps({"event_id": eid}) for eid in origin + [origin[0]]),
        encoding="utf-8",
    )
    es_file.write_text(
        "\n".join(json.dumps({"event_id": eid}) for eid in origin[:3]),
        encoding="utf-8",
    )
    dlq_pre_file.write_text(f"{origin[3]}\n", encoding="utf-8")
    dlq_post_file.write_text("", encoding="utf-8")

    # 1) file_loader 단위 검증
    assert load_event_ids_from_file(origin_file) == origin
    assert len(load_event_ids_from_file(raw_file)) == 5
    assert load_event_ids_from_file(dlq_pre_file) == [origin[3]]
    assert load_event_ids_from_file(dlq_post_file) == []

    # 2) runner.run_from_files 통합 실행 검증
    direct_result = run_from_files(
        origin_path=origin_file,
        raw_path=raw_file,
        es_path=es_file,
        dlq_pre_path=dlq_pre_file,
        dlq_post_path=dlq_post_file,
    )
    assert direct_result.passed is True
    assert direct_result.duplicate_count == 1

    # 3) runner.main CLI JSON 출력 및 종료 코드 0 확인
    exit_code = verify_loss_main(
        [
            "--origin", str(origin_file),
            "--raw", str(raw_file),
            "--es", str(es_file),
            "--dlq-pre", str(dlq_pre_file),
            "--dlq-post", str(dlq_post_file),
            "--json",
        ]
    )
    captured = capsys.readouterr()
    payload = json.loads(captured.out)

    assert exit_code == 0
    assert payload["passed"] is True
    assert payload["duplicate_count"] == 1
    assert payload["unverified_count"] == 0

    # 4) 누락 시 텍스트 리포트와 종료 코드 1 확인
    dlq_pre_file.write_text("", encoding="utf-8")
    fail_code = verify_loss_main(
        [
            "--origin", str(origin_file),
            "--raw", str(raw_file),
            "--es", str(es_file),
            "--dlq-pre", str(dlq_pre_file),
            "--dlq-post", str(dlq_post_file),
        ]
    )
    fail_out = capsys.readouterr().out
    assert fail_code == 1
    assert "evt-004" in fail_out
    assert "확정 유실로 단정하지 않음" in fail_out

    # 5) reporter.format_report 단위 출력 형식 검증
    summary = format_report(
        evaluate_loss(origin, origin, origin, [], [])
    )
    assert "상태: PASS (통과)" in summary
