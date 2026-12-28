"""G18-T-004: GoTestWAF 실행 결과를 G-14 검증 데이터(POST /ground-truth)로 기록하는 모듈."""

from __future__ import annotations

from datetime import datetime
import json
from typing import Any, Callable
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from gotestwaf.mapping import resolve_expected_rules
from gotestwaf.runner import ALLOWED_PURPOSES, PreconditionError, RunConfig, _to_utc


class GroundTruthPostError(RuntimeError):
    """검증 데이터 API(POST /ground-truth) 호출 실패 예외."""


def _format_utc_iso(dt: datetime) -> str:
    """datetime을 UTC ISO 8601(Z 접미사) 문자열로 직렬화한다."""
    return _to_utc(dt).isoformat().replace("+00:00", "Z")


def build_ground_truth_payload(
    config: RunConfig,
    source_ip: str,
    started_at: datetime,
    ended_at: datetime,
) -> dict[str, Any]:
    """G18-T-004: G-14 스키마에 맞는 GoTestWAF 검증 데이터 요청 본문을 조립한다."""
    purpose = (config.purpose or "").strip()
    if purpose not in ALLOWED_PURPOSES:
        raise PreconditionError(f"허용되지 않은 용도(purpose)입니다: {config.purpose!r}")

    technique = (config.technique or "").strip()
    if not technique:
        raise PreconditionError("공격 기법(technique)이 비어 있습니다.")

    cleaned_ip = (source_ip or "").strip()
    if not cleaned_ip:
        raise PreconditionError("출발지 IP(target)가 비어 있습니다.")

    start_utc = _to_utc(started_at)
    end_utc = _to_utc(ended_at)
    if start_utc > end_utc:
        raise PreconditionError(
            f"시작 시각이 종료 시각보다 늦습니다: started_at={start_utc.isoformat()}, ended_at={end_utc.isoformat()}"
        )

    # demo(차단 후 재접근)는 R-010을, 그 외는 기법별 기대 규칙을 사용한다.
    if config.expected_rules:
        expected_rules = [rule.strip() for rule in config.expected_rules if rule.strip()]
    else:
        expected_rules = resolve_expected_rules(technique, purpose)

    if not expected_rules:
        raise PreconditionError("기대 규칙(expected_rules)은 최소 1개 이상이어야 합니다.")

    return {
        "started_at": _format_utc_iso(start_utc),
        "ended_at": _format_utc_iso(end_utc),
        "tool": "gotestwaf",
        "purpose": purpose,
        "technique": technique,
        "target": cleaned_ip,
        "expected_rules": expected_rules,
        "source_dataset": None,
    }


def _default_http_post(url: str, headers: dict[str, str], body: bytes, timeout: float) -> tuple[int, str]:
    req = Request(url=url, data=body, headers=headers, method="POST")
    try:
        with urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read().decode("utf-8", errors="replace")
    except HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")
        return exc.code, detail
    # [수정] 응답이 없어 시간 초과(TimeoutError)된 경우도 함께 잡는다. URLError는 OSError에 포함된다.
    except OSError as exc:
        raise GroundTruthPostError(f"검증 데이터 API 연결 실패({url}): {getattr(exc, 'reason', exc)}") from exc


def post_ground_truth(
    endpoint_url: str,
    token: str,
    payload: dict[str, Any],
    *,
    timeout: float = 10.0,
    sender: Callable[[str, dict[str, str], bytes, float], tuple[int, str]] | None = None,
) -> dict[str, Any]:
    """조립된 검증 데이터 본문을 POST /ground-truth 엔드포인트로 전송한다."""
    url = (endpoint_url or "").strip()
    if not url:
        raise PreconditionError("검증 데이터 API 주소(endpoint_url)가 비어 있습니다.")

    cleaned_token = (token or "").strip()
    if not cleaned_token:
        raise PreconditionError("인증 토큰(token)이 비어 있습니다.")

    headers = {
        "Content-Type": "application/json",
        "Authorization": f"Bearer {cleaned_token}",
    }
    encoded_body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    send_fn = sender or _default_http_post

    status, response_text = send_fn(url, headers, encoded_body, timeout)
    if status not in (200, 201):
        raise GroundTruthPostError(f"검증 데이터 기록 실패(status={status}): {response_text}")

    if not response_text.strip():
        return {"status": status}
    try:
        return json.loads(response_text)
    except json.JSONDecodeError:
        return {"status": status, "raw": response_text}
