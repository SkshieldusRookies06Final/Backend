# G17a-T-004 — AWS WAF 웹 공격 규칙 필수 시험 결과표 (누락 · 타 소스 · 3회 반복)

- **정본 명세:** `Document/docs/spec/G-17_WebRules.md`, `Document/docs/stories/G-17a.md`, `Document/docs/tasks/G17-Task/G17a-T-004-누락-반복-검증.md`, `Document/docs/spec/G-06_DetectEngine.md`
- **테스트 파일:**
  - `tests/acceptance/detect/g17a/test_detect_web_missing_or_other_source.py`
  - `tests/acceptance/detect/g17a/test_detect_web_required_repetitions.py`
  - `tests/acceptance/detect/g17a/rule_harness.py` (G-06a `ConditionEvaluator` · `MinimalMatcher` 계약 동기화)
- **견본 파일:**
  - `tests/acceptance/fixtures/g17a/expected_attacks.ndjson` · `expected_cases.json` (T-002)
  - `tests/acceptance/fixtures/g17a/variant_and_normal.ndjson` · `variant_and_normal_cases.json` (T-003)
  - `tests/acceptance/fixtures/g17a/encoded_variants.json` (T-002 GoTestWAF 인코딩 보완)
  - `tests/acceptance/fixtures/g17a/missing_and_other_source.ndjson` · `missing_and_other_source_cases.json` (T-004)
- **평가 대상 규칙:** `data/postgres-init/95_seed_rules.sql` + `data/postgres-init/rules/g17a/R-*.sql` (총 18개 필수 규칙, `R-010` 제외)
- **검증일:** 2026-12-29

---

## 1. 전체 요약 (필수 사례별 3회 반복)

| 시험 범주 | 견본 수 | 반복 횟수 | 총 평가 수 | 규칙 커버리지 | 기대 결과 기준 | 결과 |
|---|---:|---:|---:|---|---|---|
| 공격 (`expected_attack`) | 18 | 3 | 54 | 18 / 18 | 기대 규칙 포함 + 등급 · 그룹(`src_ip`) 일치 | 54 / 54 PASS |
| 변형 (`variant`) | 18 | 3 | 54 | 18 / 18 | 기대 규칙 포함 + 등급 · 그룹(`src_ip`) 일치 | 54 / 54 PASS |
| 일반 정상 (`normal`) | 8 | 3 | 24 | 전체 18규칙 | `matched_rules == []`, 평가 오류 0건 | 24 / 24 PASS |
| 유사 정상 (`similar_normal`) | 18 | 3 | 54 | 18 / 18 | `matched_rules == []`, 평가 오류 0건 | 54 / 54 PASS |
| 다른 공격 (`other_attack`) | 18 | 3 | 54 | 18 / 18 | 타 공격 일치 + 배제 규칙 미일치 | 54 / 54 PASS |
| 타 소스 · 필드 누락 (`missing_or_other_source`) | 44 | 3 | 132 | 18 / 18 | 소스 필터 · `on_missing=skip` · D-03 · `RULE_ERROR` 구분 | 132 / 132 PASS |
| 보완: 인코딩 변형 · 우회 (`encoded_variant`) | 31 | 3 | 93 | 보완 10규칙 | GoTestWAF URL/이중 인코딩 · `$IFS` · `%20` 뒤 핸들러 · 중첩 난독화 기대 규칙 일치 | 93 / 93 PASS |
| 보완: 인코딩 · 오탐 유사 정상 (`encoded_similar_normal`) | 18 | 3 | 54 | 보완 10규칙 | 쿠키(`; id=123`) · `photo=https://` · 공식 GitHub 링크 포함 오탐 0건 | 54 / 54 PASS |
| **합계** | **173** | **3** | **519** | **18 / 18** | **1~3회차 기대 결과 일치 + 결정성 100%** | **519 / 519 PASS** |

---

## 2. 18개 필수 규칙별 6개 범주 × 3회 반복 매트릭스

| 규칙 ID | 공격 유형 | 등급 | 검사 필드 | 공격 (3회) | 변형 (3회) | 유사 정상 (3회) | 다른 공격 (3회) | 전체 필드 누락 (3회) | 종합 |
|---|---|---|---|---|---|---|---|---|---|
| R-006 | SQL Injection | P2 | `url_path`, `url_query`, `http_headers` | 3/3 PASS | 3/3 PASS | 3/3 PASS | 3/3 PASS | 3/3 PASS (키 누락 → skip) | PASS |
| R-007 | XSS | P2 | `url_path`, `url_query`, `http_headers` | 3/3 PASS | 3/3 PASS | 3/3 PASS | 3/3 PASS | 3/3 PASS (`null` → skip) | PASS |
| R-008 | Path Traversal · LFI | P2 | `url_path`, `url_query` | 3/3 PASS | 3/3 PASS | 3/3 PASS | 3/3 PASS | 3/3 PASS (키 누락 → skip) | PASS |
| R-009 | RFI | P1 | `url_query` | 3/3 PASS | 3/3 PASS | 3/3 PASS | 3/3 PASS | 3/3 PASS (`null` → skip) | PASS |
| R-011 | OS Command Injection | P1 | `url_path`, `url_query`, `http_headers` | 3/3 PASS | 3/3 PASS | 3/3 PASS | 3/3 PASS | 3/3 PASS (`null` → skip) | PASS |
| R-012 | Log4j RCE | P1 | `url_path`, `url_query`, `http_headers` | 3/3 PASS | 3/3 PASS | 3/3 PASS | 3/3 PASS | 3/3 PASS (키 누락 → skip) | PASS |
| R-013 | LDAP Injection | P2 | `url_query`, `http_headers` | 3/3 PASS | 3/3 PASS | 3/3 PASS | 3/3 PASS | 3/3 PASS (`null` → skip) | PASS |
| R-014 | SSTI | P1 | `url_path`, `url_query`, `http_headers` | 3/3 PASS | 3/3 PASS | 3/3 PASS | 3/3 PASS | 3/3 PASS (키 누락 → skip) | PASS |
| R-015 | CRLF Injection | P2 | `url_path`, `url_query` | 3/3 PASS | 3/3 PASS | 3/3 PASS | 3/3 PASS | 3/3 PASS (`null` → skip) | PASS |
| R-016 | SSI Injection | P1 | `url_path`, `url_query` | 3/3 PASS | 3/3 PASS | 3/3 PASS | 3/3 PASS | 3/3 PASS (키 누락 → skip) | PASS |
| R-017 | 민감 경로 접근 | P3 | `url_path` | 3/3 PASS | 3/3 PASS | 3/3 PASS | 3/3 PASS | 3/3 PASS (`null` → skip) | PASS |
| R-018 | 비허용 HTTP Method | P3 | `http_method` (`not_in`) | 3/3 PASS | 3/3 PASS | 3/3 PASS | 3/3 PASS | 3/3 PASS (키 누락 → skip) | PASS |
| R-019 | 악성 스캐너 접근 의심 | P3 | `user_agent`, `http_headers` | 3/3 PASS | 3/3 PASS | 3/3 PASS | 3/3 PASS | 3/3 PASS (`null` → skip) | PASS |
| R-020 | 비정상 Host 접근 | P3 | `http_headers` (`regex`+`not_regex`) | 3/3 PASS | 3/3 PASS | 3/3 PASS | 3/3 PASS | 3/3 PASS (키 누락 → skip) | PASS |
| R-021 | 비정상 JWT 탐지 | P2 | `http_headers` | 3/3 PASS | 3/3 PASS | 3/3 PASS | 3/3 PASS | 3/3 PASS (`null` → skip) | PASS |
| R-022 | 비정상 Origin 접근 | P3 | `http_method`, `http_headers` (`not_regex`) | 3/3 PASS | 3/3 PASS | 3/3 PASS | 3/3 PASS | 3/3 PASS (키 누락 → skip) | PASS |
| R-023 | NoSQL Injection | P2 | `url_path`, `url_query` | 3/3 PASS | 3/3 PASS | 3/3 PASS | 3/3 PASS | 3/3 PASS (`null` → skip) | PASS |
| R-024 | 비허용 외부 리다이렉트 | P2 | `url_path`, `url_query` | 3/3 PASS | 3/3 PASS | 3/3 PASS | 3/3 PASS | 3/3 PASS (키 누락 → skip) | PASS |

> 일반 정상(`normal`) 8건은 전체 18규칙에 대해 매 회차 `matched_rules == []`로 24/24 PASS 확인 완료.

---

## 3. 타 로그 소스 · 필드 누락 · `on_missing` 정책 세부 결과표 (44건)

| 세부 범주 | 건수 | 검증 내용 | 기대 결과 | 3회 반복 결과 |
|---|---:|---|---|---|
| `other_source` | 8 | `cloudtrail`(3) · `web`(3) · `source_type` 키 누락(1) · `source_type: null`(1)에 웹 공격 페이로드 포함 | `matched=[]`, `skipped=[]`, `errors=[]` | 24 / 24 PASS |
| `missing_all_fields` | 18 | 18개 필수 규칙별 검사 필드 전체 누락(키 미존재 9건 · `null` 9건) | `matched=[]`, 대상 규칙 `skipped`, `errors=[]` | 54 / 54 PASS |
| `missing_negated_op` | 6 | `R-018`(`not_in`), `R-020`(`not_regex`), `R-022`(`not_regex`)의 키 누락 · `null` 대칭 검증 | 부정 반전 오탐 없음, 대상 규칙 `skipped`, `errors=[]` | 18 / 18 PASS |
| `missing_partial_any` | 6 | `any` 규칙(`R-006`, `R-008`, `R-013`, `R-019`) 일부 필드 누락 + 타 필드 공격(5) / 정상(1) | 공격 5건 정상 탐지, 정상 1건 `NotMatched`(skip 아님), `errors=[]` | 18 / 18 PASS |
| `missing_partial_all` | 2 | `R-022`(`all`)에서 `http_method="PUT"` 일치·`http_headers` 누락(1), `http_method` 누락·비허용 Origin(1) | `matched=[]`, `R-022 in skipped`, `errors=[]` | 6 / 6 PASS |
| `missing_group_key` | 2 | `R-006`(키 누락) · `R-017`(`null`)에서 `src_ip` 누락 | 탐지 생성 + `group={"name":"src_ip","value":""}` (D-03) | 6 / 6 PASS |
| `type_error_vs_missing` | 2 | ① `url_path` 배열(`R-017`) → `Failed`(`RULE_ERROR`, skip 아님), ② `url_path` 배열 + `url_query` SQLi(`R-006`) → G-06 `any` 계약대로 `Matched` | `on_missing=skip`과 `RULE_ERROR` 분리, `any` 오류 내성 확인 | 6 / 6 PASS |

---

## 4. 확인 명령 및 로컬 실행 결과

```powershell
pytest Backend/tests/acceptance/detect/g17a -v
```

- **실행 결과:** `10 passed in 0.64s` (T-002 · T-003 · T-004 · 인코딩 변형 전체 통과)
- **역검증(변이 테스트):**
  - (1) `rule_harness.py`의 `source_types` 필터를 임시 우회했을 때 `test_detect_web_missing_or_other_source` FAIL 확인 후 원복
  - (2) `rule_harness.py`의 `not_in` 필드 누락 처리를 임시 변조(누락을 `Matched`로 오판)했을 때 `test_detect_web_missing_or_other_source` FAIL 확인 후 원복
  - (3) `R-006_sqli.sql` 조건을 임시 변조했을 때 `test_detect_web_required_repetitions` 3회차 모두 FAIL 확인 후 원복
