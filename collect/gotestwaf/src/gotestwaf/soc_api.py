"""G18-T-005: SOC API(GET /events, GET /alerts) 조회와 대상 ALB 차단 확인 요청."""

from __future__ import annotations

from datetime import datetime
import inspect
import json
from typing import Any
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

from gotestwaf.ground_truth import _format_utc_iso
from gotestwaf.models import (
    DEFAULT_HTTP_TIMEOUT_SECONDS,
    AlertsFetcher,
    EventsFetcher,
    HttpGetter,
    IntegrationQueryError,
)
from gotestwaf.runner import PreconditionError


def _extract_items(payload: Any, keys: tuple[str, ...]) -> list[dict[str, Any]]:
    if isinstance(payload, list):
        return [item for item in payload if isinstance(item, dict)]
    if isinstance(payload, dict):
        for key in keys:
            candidate = payload.get(key)
            if isinstance(candidate, list):
                return [item for item in candidate if isinstance(item, dict)]
    return []


def _default_http_get(url: str, headers: dict[str, str], timeout: float) -> tuple[int, str]:
    req = Request(url=url, headers=headers, method="GET")
    try:
        with urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read().decode("utf-8", errors="replace")
    except HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")
        return exc.code, detail
    # [수정] 응답이 없어 시간 초과(TimeoutError)된 경우도 함께 잡는다. URLError는 OSError에 포함된다.
    except OSError as exc:
        raise IntegrationQueryError(f"API 연결 실패({url}): {getattr(exc, 'reason', exc)}") from exc


def _default_http_head(url: str, timeout: float) -> tuple[int, str]:
    req = Request(url=url, headers={"User-Agent": "Mozilla/5.0"}, method="HEAD")
    try:
        with urlopen(req, timeout=timeout) as resp:
            return resp.status, ""
    except HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")
        return exc.code, detail
    # [수정] 응답이 없어 시간 초과(TimeoutError)된 경우도 함께 잡는다. URLError는 OSError에 포함된다.
    except OSError as exc:
        raise PreconditionError(f"대상 ALB 차단 상태 확인 실패({url}): {getattr(exc, 'reason', exc)}") from exc


def make_http_events_fetcher(
    endpoint_url: str,
    token: str,
    *,
    timeout: float = DEFAULT_HTTP_TIMEOUT_SECONDS,
    getter: HttpGetter | None = None,
) -> EventsFetcher:
    """GET /events에서 AWS WAF 이벤트를 조회하는 기본 fetcher를 만든다.

    쿼리는 G-08 명세의 요청 표를 따른다. action은 표에 없어 400이므로 받은 뒤에 거른다.
    """
    get_fn = getter or _default_http_get
    base_url = endpoint_url.strip()
    headers = {"Authorization": f"Bearer {token.strip()}", "Accept": "application/json"}

    def _fetch(source_ip: str, started_at: datetime, upper_bound: datetime) -> list[dict[str, Any]]:
        query = urlencode(
            {
                "source_type": "aws_waf",
                "src_ip": source_ip.strip(),
                "from": _format_utc_iso(started_at),
                "to": _format_utc_iso(upper_bound),
            }
        )
        url = f"{base_url}?{query}"
        status, body = get_fn(url, headers, timeout)
        if status != 200:
            raise IntegrationQueryError(f"이벤트 조회 실패(status={status}): {body}")
        try:
            parsed = json.loads(body) if body.strip() else []
        except json.JSONDecodeError as exc:
            raise IntegrationQueryError(f"이벤트 응답 JSON 파싱 실패: {exc}") from exc
        return _extract_items(parsed, ("items", "events", "data", "content"))

    return _fetch


def make_http_alerts_fetcher(
    endpoint_url: str,
    token: str,
    *,
    timeout: float = DEFAULT_HTTP_TIMEOUT_SECONDS,
    getter: HttpGetter | None = None,
) -> AlertsFetcher:
    """GET /alerts 엔드포인트에서 G-07 공식 쿼리(status·priority)로 알림 목록을 조회하는 fetcher를 만든다.

    G-07_AlertFeed.md 기준 GET /alerts는 status와 priority만 지원하며 모르는 쿼리(src_ip·start·end)는
    무시하고 priority(P1→P2→P3) · occurred_at DESC 순으로 앞 100건만 돌려준다.
    따라서 기대 규칙의 priority로 좁혀 조회해 P1 100건 적체로 P2·P3 알림이 밀리지 않게 한다.
    """
    get_fn = getter or _default_http_get
    base_url = endpoint_url.strip()
    headers = {"Authorization": f"Bearer {token.strip()}", "Accept": "application/json"}

    def _fetch(
        source_ip: str,
        started_at: datetime,
        upper_bound: datetime,
        *,
        priorities: tuple[str, ...] | None = None,
        statuses: tuple[str, ...] = ("NEW", "ACK"),
    ) -> list[dict[str, Any]]:
        params: list[tuple[str, str]] = []
        for st in statuses:
            cleaned_st = st.strip().upper()
            if cleaned_st:
                params.append(("status", cleaned_st))
        if priorities:
            for prio in priorities:
                cleaned_prio = prio.strip().upper()
                if cleaned_prio:
                    params.append(("priority", cleaned_prio))
        query = urlencode(params)
        url = f"{base_url}?{query}" if query else base_url
        status, body = get_fn(url, headers, timeout)
        if status != 200:
            raise IntegrationQueryError(f"알림 조회 실패(status={status}): {body}")
        try:
            parsed = json.loads(body) if body.strip() else []
        except json.JSONDecodeError as exc:
            raise IntegrationQueryError(f"알림 응답 JSON 파싱 실패: {exc}") from exc
        return _extract_items(parsed, ("items", "alerts", "data", "content"))

    return _fetch


def _priority_search_order(priority: str) -> tuple[str, ...]:
    """기대 규칙 등급부터 상위 등급 순으로 개별 조회 순서를 반환한다.

    한 이벤트가 상위 등급 규칙과 함께 걸리면 알림의 대표 priority가 상위 등급으로 저장되므로(02-3_Alert.md),
    기대 등급을 먼저 조회하고 못 찾으면 상위 등급을 등급별로 따로 조회한다(묶어 조회하면 P1 100건에 밀림).
    """
    cleaned = (priority or "").strip().upper()
    if cleaned == "P3":
        return ("P3", "P2", "P1")
    if cleaned == "P2":
        return ("P2", "P1")
    return ("P1",)


def _fetcher_accepts_priorities(fetcher: AlertsFetcher) -> bool:
    try:
        sig = inspect.signature(fetcher)
    except (TypeError, ValueError):
        return False
    params = sig.parameters
    return "priorities" in params or any(
        p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values()
    )


def _call_alerts_fetcher(
    fetcher: AlertsFetcher,
    *,
    source_ip: str,
    started_at: datetime,
    upper_bound: datetime,
    priorities: tuple[str, ...] | None,
) -> list[dict[str, Any]]:
    """priorities 키워드 인자를 지원하는 fetcher에는 등급 필터를 전달하고, 3-인자 테스트 fetcher도 호환한다."""
    if _fetcher_accepts_priorities(fetcher):
        return fetcher(source_ip, started_at, upper_bound, priorities=priorities)
    return fetcher(source_ip, started_at, upper_bound)
