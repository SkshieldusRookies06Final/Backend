# G17a-T-001 — AWS WAF 로그 필드 확인 및 합의 기록

- 정본 명세: `SkshieldusRookies06Final/Document` → `docs/spec/G-17_WebRules.md`, `docs/tasks/G17-Task/G17a-T-001-로그-필드-확인.md`
- 참조 명세: `docs/spec/02-1_EventSchema.md`, `docs/tasks/G13-Task/G13a-T-002-WAF-필드-옮기기.md`
- 참조 실측: `Document/AWS/waf-evaluation-report-2026-December-13-*.csv` (총 816건 중 WAF 미차단 공격 `passed/failed` 150건: `URLParam` 74, `URLPath` 62, `Header` 11, `UserAgent` 3)
- 선행: G-13a · G-06b

## 1. 원본 대비 정규화 필드 가용 여부

| WAF 원본 항목 | 정규화 필드명 | 사용 가능 여부 | 비고 |
|---|---|---|---|
| URI (`httpRequest.uri`) | `url_path` | **사용 가능** | `G13a-T-002` 및 `02-1_EventSchema.md` 확정. GoTestWAF 미차단 `URLPath` 62건 대응 |
| Args (`httpRequest.args`) | `url_query` | **사용 가능** | `G13a-T-002` 및 `02-1_EventSchema.md` 확정. GoTestWAF 미차단 `URLParam` 74건 대응 |
| Method (`httpRequest.httpMethod`) | `http_method` | **사용 가능** | `G13a-T-002` 및 `02-1_EventSchema.md` 확정 |
| Headers (`httpRequest.headers`) | `http_headers`, `user_agent` | **스키마 추가 확정 (반영 요청)** | `02-1_EventSchema.md` 24개 필드에 `http_headers`·`user_agent` 추가 확정. GoTestWAF 미차단 `Header` 11건·`UserAgent` 3건 및 `R-019~R-022` 탐지를 위해 G-13/G-04/G-06 반영 필요 |

- **공통 사용 필드 (`aws_waf`)**: `source_type` (`"aws_waf"`), `src_ip` (그룹 키), `action` (`allow`/`deny`), `rule_labels` (`R-010`용 `soc:blocklist`)
- **`aws_waf` 미사용(비움) 필드**: `user`, `user_type`, `dst_ip`, `dst_port`

## 2. 필수 / 보류 규칙 판정 및 사유

> 모든 규칙은 공통으로 `source_type="aws_waf"`, `group_by="src_ip"`를 사용한다. (`R-010`은 G17b-T-001 범위)

| 규칙 ID | 공격 유형 | 등급 | 명세상 검사 대상 | 사용 정규화 필드 | 판정 (필수/보류) | 판정 사유 |
|---|---|---|---|---|---|---|
| R-006 | SQL Injection | P2 | URI, Args, Headers | `url_path`, `url_query`, `http_headers` | **필수** | `url_path`, `url_query` + 추가 확정된 `http_headers`로 완전 지원 |
| R-007 | XSS | P2 | URI, Args, Headers | `url_path`, `url_query`, `http_headers` | **필수** | `url_path`, `url_query` + 추가 확정된 `http_headers`로 완전 지원 |
| R-008 | Path Traversal · LFI | P2 | URI, Args | `url_path`, `url_query` | **필수** | `url_path`, `url_query` 현재 스키마에서 지원 |
| R-009 | RFI | P1 | Args | `url_query` | **필수** | `url_query` 현재 스키마에서 지원 |
| R-011 | OS Command Injection | P1 | URI, Args, Headers | `url_path`, `url_query`, `http_headers` | **필수** | `url_path`, `url_query` + 추가 확정된 `http_headers`로 완전 지원 |
| R-012 | Log4j RCE | P1 | URI, Args, Headers | `url_path`, `url_query`, `http_headers` | **필수** | `url_path`, `url_query` + 추가 확정된 `http_headers`로 완전 지원 |
| R-013 | LDAP Injection | P2 | Args, Headers | `url_query`, `http_headers` | **필수** | `url_query` + 추가 확정된 `http_headers`로 완전 지원 |
| R-014 | SSTI | P1 | URI, Args, Headers | `url_path`, `url_query`, `http_headers` | **필수** | `url_path`, `url_query` + 추가 확정된 `http_headers`로 완전 지원 |
| R-015 | CRLF Injection | P2 | URI, Args | `url_path`, `url_query` | **필수** | `url_path`, `url_query` 현재 스키마에서 지원 |
| R-016 | SSI Injection | P1 | URI, Args | `url_path`, `url_query` | **필수** | `url_path`, `url_query` 현재 스키마에서 지원 |
| R-017 | 민감 경로 접근 | P3 | URI | `url_path` | **필수** | `url_path` 현재 스키마에서 지원 |
| R-018 | 비허용 HTTP Method | P3 | Method | `http_method` | **필수** | `http_method` 현재 스키마에서 지원 |
| R-019 | 악성 스캐너 접근 의심 | P3 | Headers (UA) | `user_agent` (또는 `http_headers`) | **필수** | `user_agent` / `http_headers` 스키마 추가 확정 |
| R-020 | 비정상 Host 접근 | P3 | Headers | `http_headers` | **필수** | `http_headers` (`Host` 등) 스키마 추가 확정 |
| R-021 | 비정상 JWT 탐지 | P2 | Headers | `http_headers` | **필수** | `http_headers` (`Authorization` 등) 스키마 추가 확정 |
| R-022 | 비정상 Origin 접근 | P3 | Headers, Method | `http_headers`, `http_method` | **필수** | `http_headers` (`Origin`) + `http_method`로 지원 |
| R-023 | NoSQL Injection | P2 | URI, Args | `url_path`, `url_query` | **필수** | `url_path`, `url_query` 현재 스키마에서 지원 |
| R-024 | 비허용 외부 리다이렉트 | P2 | URI, Args | `url_path`, `url_query` | **필수** | `url_path`, `url_query` 현재 스키마에서 지원 |

## 3. 담당자 합의 기록

- **확정일**: 2026-12-18
- **합의 확정 내용**:
  1. `02-1_EventSchema.md` 및 `seams/event-schema.json`에 **`user_agent`**, **`http_headers`** 필드를 추가하는 것으로 확정한다.
  2. 이에 따라 `R-006 ~ R-024`(`R-010` 제외) **전체 18개 규칙을 보류 없이 필수 구현 대상**으로 진행한다.
- **타 담당 전달 사항** *(G17a-T-001 제약상 큰 명세는 직접 수정하지 않고 담당자에게 전달)*:
  - **G-04 / 스키마 담당**: `02-1_EventSchema.md` 및 `seams/event-schema.json`에 `user_agent`(string · 선택), `http_headers`(object 또는 array/string · 선택) 필드 추가 반영 요청
  - **G-13 담당 (`G13a-T-002`)**: AWS WAF `httpRequest.headers`에서 `user_agent` 및 `http_headers`를 정규화 필드로 옮기도록 매핑 추가 요청
