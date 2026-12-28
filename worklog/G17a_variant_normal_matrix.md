# G17a-T-003 — 정상·변형·유사 정상·다른 공격 견본별 기대 결과 대조표

- **정본 명세:** `Document/docs/spec/G-17_WebRules.md`, `Document/docs/stories/G-17a.md`, `Document/docs/tasks/G17-Task/G17a-T-003-정상-변형-견본.md`
- **테스트 파일:** `tests/acceptance/detect/g17a/test_detect_web_variant_and_normal.py`
- **견본 파일:** `tests/acceptance/fixtures/g17a/variant_and_normal.ndjson`, `tests/acceptance/fixtures/g17a/variant_and_normal_cases.json`
- **평가 대상 규칙:** `data/postgres-init/95_seed_rules.sql` + `data/postgres-init/rules/g17a/R-*.sql` (총 18개 필수 규칙, `R-010` 제외)
- **검증일:** 2026-12-28 (총 62건 전체 일치, 평가 오류 0건, 오탐 0건)

---

## 요약

| 범주 (`category`) | 건수 | 규칙 커버리지 | 기대 결과 기준 | 검증 결과 |
|---|---:|---|---|---|
| `variant` (공격 변형) | 18 | 18 / 18 | 기대 규칙 포함 + 등급·그룹(`src_ip`) 일치 | 18 / 18 PASS |
| `normal` (일반 정상) | 8 | 전체 18규칙 | `matched_rules == []` (오탐 0건) | 8 / 8 PASS |
| `similar_normal` (유사 정상) | 18 | 18 / 18 | `matched_rules == []` (오탐 0건) | 18 / 18 PASS |
| `other_attack` (다른 공격) | 18 | 18 / 18 | 타 공격 기대 규칙 일치 + 대상 규칙 미일치 | 18 / 18 PASS |
| **합계** | **62** | **18 / 18** | | **62 / 62 PASS** |

---

## 1. 공격 변형 (`variant`, 18건)

| 견본 ID (끝 4자리) | 대상 규칙 | 등급 | 변형 포인트 (필드·페이로드) | 기대 `matched_rules` | 실제 결과 |
|---|---|---|---|---|---|
| `...0006` | R-006 | P2 | `http_headers` 내 대소문자 혼용·URL 인코딩 `UnIoN%20AlL%20SeLeCt` | `["R-006"]` | 일치 (PASS) |
| `...0007` | R-007 | P2 | `http_headers` `referer` 내 `<img src=x onerror=alert(1)>` | `["R-007"]` | 일치 (PASS) |
| `...0008` | R-008 | P2 | `url_query` 내 `file=..%2f..%2fwin.ini` | `["R-008"]` | 일치 (PASS) |
| `...0009` | R-009 | P1 | `url_query` 내 `include=php://filter/...` | `["R-009"]` | 일치 (PASS) |
| `...0011` | R-011 | P1 | `http_headers` 내 `%7c%20whoami` | `["R-011"]` | 일치 (PASS) |
| `...0012` | R-012 | P1 | `url_query` 내 `%24%7bjndi%3aldap://...%7d` | `["R-012"]` | 일치 (PASS) |
| `...0013` | R-013 | P2 | `http_headers` 내 `admin%29%28%7c%28uid=*` | `["R-013"]` | 일치 (PASS) |
| `...0014` | R-014 | P1 | `http_headers` 내 `{{''.__class__.__mro__[1].__subclasses__()}}` | `["R-014"]` | 일치 (PASS) |
| `...0015` | R-015 | P2 | `url_query` 내 `code=ko%0d%0aLocation:%20https://evil.example` | `["R-015"]` | 일치 (PASS) |
| `...0016` | R-016 | P1 | `url_path` 내 `/pages/%3c!--%20#include%20virtual="/etc/motd"-->` | `["R-016"]` | 일치 (PASS) |
| `...0017` | R-017 | P3 | `url_path` 대문자 혼용 `/.GIT/config` | `["R-017"]` | 일치 (PASS) |
| `...0018` | R-018 | P3 | `http_method` WebDAV `PROPFIND` | `["R-018"]` | 일치 (PASS) |
| `...0019` | R-019 | P3 | `http_headers` `User-Agent: Nuclei - Open-source project (v3.2)` | `["R-019"]` | 일치 (PASS) |
| `...0020` | R-020 | P3 | `http_headers` 대문자 `HOST: spoofed.attacker.example:8443` | `["R-020"]` | 일치 (PASS) |
| `...0021` | R-021 | P2 | `http_headers` 서명 누락 JWT `Bearer header.payload.` | `["R-021"]` | 일치 (PASS) |
| `...0022` | R-022 | P3 | `PUT` 요청 + 포트 포함 외부 `Origin: http://attacker.example:8080` | `["R-022"]` | 일치 (PASS) |
| `...0023` | R-023 | P2 | `url_path` 내 `/api/items/%24gt/0` | `["R-023"]` | 일치 (PASS) |
| `...0024` | R-024 | P2 | `url_path` 내 `/auth/callback/next=%2f%2fphishing.example/login` | `["R-024"]` | 일치 (PASS) |

> 참고: `R-006`, `R-011`, `R-014`, `R-016`, `R-023`의 GoTestWAF 추가 URL/이중 인코딩 변형 18건은 `tests/acceptance/detect/g17a/test_detect_web_encoded_variants.py`에서도 별도 유지·검증한다.

---

## 2. 일반 정상 (`normal`, 8건)

| 견본 ID (끝 4자리) | 요청 요약 | 기대 `matched_rules` | 실제 결과 |
|---|---|---|---|
| `...0001` | `GET /` 메인 페이지 (허용 ALB Host · 브라우저 UA) | `[]` | 일치 (PASS) |
| `...0002` | `GET /rest/products/search?q=apple%20juice&page=1` | `[]` | 일치 (PASS) |
| `...0003` | `GET /assets/public/images/products/orange_juice.jpg` | `[]` | 일치 (PASS) |
| `...0004` | `POST /api/Users` (허용 ALB Origin) | `[]` | 일치 (PASS) |
| `...0005` | `GET /rest/user/whoami` (정상 3파트 서명 JWT) | `[]` | 일치 (PASS) |
| `...0006` | `PUT /api/BasketItems/42` (허용 `localhost:3000` Host·Origin) | `[]` | 일치 (PASS) |
| `...0007` | `DELETE /api/BasketItems/42` (Origin 헤더 없음) | `[]` | 일치 (PASS) |
| `...0008` | `OPTIONS /api/Products` (CORS 프리플라이트) | `[]` | 일치 (PASS) |

---

## 3. 유사 정상 (`similar_normal`, 18건)

| 견본 ID (끝 4자리) | 경계 검증 대상 | 유사 정상 페이로드 요약 | 기대 `matched_rules` | 실제 결과 |
|---|---|---|---|---|
| `...0006` | R-006 | `q=union+square+market+and+select+organic+apples` | `[]` | 일치 (PASS) |
| `...0007` | R-007 | `q=manuscript+review+and+click+guide` | `[]` | 일치 (PASS) |
| `...0008` | R-008 | `/docs/release-v1..v2/changelog.md` | `[]` | 일치 (PASS) |
| `...0009` | R-009 | `template=invoice_default.html&page=2` | `[]` | 일치 (PASS) |
| `...0011` | R-011 | `note=apples;bananas&filter=catalog` | `[]` | 일치 (PASS) |
| `...0012` | R-012 | `promo=save_${50}_today` | `[]` | 일치 (PASS) |
| `...0013` | R-013 | `label=(organic)(fresh)` | `[]` | 일치 (PASS) |
| `...0014` | R-014 | `greeting={{customer_name}}` | `[]` | 일치 (PASS) |
| `...0015` | R-015 | `memo=set-cookie-policy%20and%20location-guide` | `[]` | 일치 (PASS) |
| `...0016` | R-016 | `html=<!-- normal user note -->` | `[]` | 일치 (PASS) |
| `...0017` | R-017 | `/docs/environment-and-backup-guide` | `[]` | 일치 (PASS) |
| `...0018` | R-018 | `HEAD /health` (허용 메서드) | `[]` | 일치 (PASS) |
| `...0019` | R-019 | `User-Agent: Mozilla/5.0 (compatible; Googlebot/2.1; ...)` | `[]` | 일치 (PASS) |
| `...0020` | R-020 | `host: 127.0.0.1:8080` (포트 포함 허용 로컬 Host) | `[]` | 일치 (PASS) |
| `...0021` | R-021 | 정상 HS256 3파트 서명 JWT | `[]` | 일치 (PASS) |
| `...0022` | R-022 | `GET /api/Products` + 외부 `origin: https://partner.example` | `[]` | 일치 (PASS) |
| `...0023` | R-023 | `budget=$500&ref=db.guide.overview` | `[]` | 일치 (PASS) |
| `...0024` | R-024 | `redirect=/account/orders&next=/home` (상대 경로) | `[]` | 일치 (PASS) |

---

## 4. 다른 공격 (`other_attack`, 18건)

| 견본 ID (끝 4자리) | 배제 검증 대상 규칙 | 입력된 타 공격 유형 | 기대 `matched_rules` | 배제 규칙 미일치 | 실제 결과 |
|---|---|---|---|---|---|
| `...0006` | R-006 | NoSQLi (`id[$ne]=null`) | `["R-023"]` | R-006 미일치 | 일치 (PASS) |
| `...0007` | R-007 | SSI (`<!--#exec cmd="id"-->`) | `["R-016"]` | R-007 미일치 | 일치 (PASS) |
| `...0008` | R-008 | 민감 경로 (`/.env`) | `["R-017"]` | R-008 미일치 | 일치 (PASS) |
| `...0009` | R-009 | Open Redirect (`to=https://...`) | `["R-024"]` | R-009 미일치 | 일치 (PASS) |
| `...0011` | R-011 | SQLi (`q=1' OR '1'='1`) | `["R-006"]` | R-011 미일치 | 일치 (PASS) |
| `...0012` | R-012 | SSTI (`name={{7*7}}`) | `["R-014"]` | R-012 미일치 | 일치 (PASS) |
| `...0013` | R-013 | XSS (`<script>alert(1)</script>`) | `["R-007"]` | R-013 미일치 | 일치 (PASS) |
| `...0014` | R-014 | Log4j (`${jndi:ldap://...}`) | `["R-012"]` | R-014 미일치 | 일치 (PASS) |
| `...0015` | R-015 | Path Traversal (`../../etc/passwd`) | `["R-008"]` | R-015 미일치 | 일치 (PASS) |
| `...0016` | R-016 | XSS (`<img src=x onerror=alert(1)>`) | `["R-007"]` | R-016 미일치 | 일치 (PASS) |
| `...0017` | R-017 | LFI (`..%2f..%2fwin.ini`) | `["R-008"]` | R-017 미일치 | 일치 (PASS) |
| `...0018` | R-018 | 허용 `POST` + 비정상 Origin | `["R-022"]` | R-018 미일치 | 일치 (PASS) |
| `...0019` | R-019 | 비정상 Host (`evil-spoofed-host.example`) | `["R-020"]` | R-019 미일치 | 일치 (PASS) |
| `...0020` | R-020 | 스캐너 UA (`nikto/2.5.0`) + 허용 Host | `["R-019"]` | R-020 미일치 | 일치 (PASS) |
| `...0021` | R-021 | 정상 JWT + `PATCH` 비정상 Origin | `["R-022"]` | R-021 미일치 | 일치 (PASS) |
| `...0022` | R-022 | 허용 Origin + `alg:none` JWT | `["R-021"]` | R-022 미일치 | 일치 (PASS) |
| `...0023` | R-023 | SQLi (`UNION SELECT 1,2--`) | `["R-006"]` | R-023 미일치 | 일치 (PASS) |
| `...0024` | R-024 | RFI (`template=http://...`) | `["R-009"]` | R-024 미일치 | 일치 (PASS) |
