# backend — 서비스 · 수집 · 정규화 · 스트림 · 탐지 · 로컬 컴포즈

맡는 파트: 백엔드 · 수집·정규화 · 스트림·탐지 파트. 인프라 담당도 로컬 컴포즈 · DB 초기화를 이 레포에서 고친다(공통 결정 기록 ADR-154)

| 폴더 | 무엇 | 언어 · 실행 | 스토리 |
|---|---|---|---|
| `services/gateway` | 게이트웨이 — 토큰 확인 · 라우팅 · 서비스 찾기 · 요청 추적 | Spring Cloud | G-01 · G-02 |
| `services/auth` | 인증 서비스 — 가입 · 로그인 · 토큰 · `GET /auth/me` · 감사 기록 (DB 계정 `auth_service`) | Spring Boot | G-02 · G-22 |
| `services/alert` | 알림 서비스 — 알림 조회 · 확인과 종결 · 알림 스트림 · 대응 (DB 계정 `alert_service`) | Spring Boot | G-07 · G-19 · G-20 · G-31 |
| `services/search` | 이벤트 검색 서비스 — 이벤트 검색과 상세(Elasticsearch) | Spring Boot | G-08 · G-09 |
| `services/report` | 보고·검증 서비스 — 검증 데이터 · 탐지 성능 평가 · 보고서 통계 · LLM 보고서 초안 (DB 계정 `report_service`) | Spring Boot | G-14 · G-21 · G-27 · G-28 |
| `spark/detect-job` | 탐지 작업 — 정규화 토픽을 규칙에 대어 `alerts.new`에 쓴다 (DB 계정 `detect_job`) | Scala · Spark 3.5.1 | G-06 · G-16 · G-17 · G-25 |
| `spark/alert-writer` | 알림 처리 작업 — `alerts.new`를 알림 테이블에 한 번만 저장 (DB 계정 `alert_writer`) | Scala · Spark 3.5.1 | G-07 |
| `collect/collector-agent` | 수집 에이전트 — CloudWatch Logs(CloudTrail · AWS WAF)를 읽어 raw 토픽에 보낸다 | Python | G-04 · G-13 · G-23 |
| `collect/replay` | 리플레이 스크립트 — 공개 공격 기록을 수집 엔드포인트로 넣는다 | Python | G-15 |
| `collect/nifi` | NiFi 흐름 둘 — 정규화(raw → 정규화 토픽) · 적재(정규화 토픽 → Elasticsearch) | NiFi 2.13.0 | G-04 · G-05 · G-13 · G-24 |
| `collect/fluent-bit` | Juice Shop 웹 접속 로그를 raw 토픽에 보내는 설정 | Fluent Bit 5.2.1 | G-24 |
| `seams/event-schema.json` | 정규화 이벤트 스키마(문서 레포 사본) | — | 모두 |
| `infra/docker-compose.yml` | 로컬 컴포즈 — 전 구간을 복제 수 1로 올린다. `test` 프로필에 시험 컨테이너 | Docker Compose | G-01 · G-02 |
| `data/postgres-init/` | PostgreSQL 초기화 파일(테이블 · 서비스 계정). [`data/README.md`](data/README.md) | SQL · sh | G-01 · G-02 · G-07 · G-14 |
| `tests/acceptance/` | 인수조건 시험(pytest). [`tests/README.md`](tests/README.md) | Python | 모두 |
| `.env.example` | 컴포즈가 읽는 공통 값의 견본. 비밀 값은 `.env.secrets`(올리지 않는다) | — | G-01 · G-02 |

폴더 이름은 태스크 파일의 `수정 허용` 경로를 따른다(`services/auth` · `services/alert` · `services/gateway` · `services/report` · `spark/alert-writer`). `services/search` · `spark/detect-job`은 태스크에 경로가 없어 같은 꼴로 지었다.

버전은 기본 설계서 [구성요소와 버전](https://github.com/SkshieldusRookies06Final/Document/blob/main/docs/spec/02_DevSpec.md#구성요소와-버전)을 따른다. 거기 없는 것은 공통 결정 기록 ADR-155 · ADR-156이 정했다.

| 무엇 | 버전 | 적힌 곳 |
|---|---|---|
| Java(서비스) | 21 | `build.gradle`(toolchain — PC에 없으면 Gradle이 받는다) |
| Spring Boot · Spring Cloud | 4.2.0 · 2026.0.0 | `build.gradle` |
| Gradle | 9.9.4 | `gradle/wrapper/gradle-wrapper.properties` |
| Scala · sbt | 2.12.18 · 1.13.2 | `spark/build.sbt` · `spark/project/build.properties` |
| Python(수집 에이전트 · 리플레이) | 3 — 작은 버전은 담당이 정한다 | `collect/*/pyproject.toml` |

## 처음 받았을 때
1. 같은 폴더에 `Document`와 이 레포를 나란히 받는다 — `폴더/Document` · `폴더/backend`.
2. 서비스: `./gradlew check`(Windows는 `gradlew.bat check`). Gradle을 따로 깔지 않는다.
3. Spark 작업: `cd spark` 뒤 `sbt test`. sbt는 PC에 깐다(JDK 17).
4. 전 구간: `.env.example`을 `.env`로 복사하고, 인프라 담당에게 받은 `.env.secrets`를 옆에 둔다. `bash scripts/gen-kafka-tls.sh`로 Kafka 인증서(`infra/certs`)를 만든 뒤(Windows는 Git Bash나 WSL에서) `docker compose -f infra/docker-compose.yml --env-file .env up -d`. `.env.secrets`가 없으면 PostgreSQL 초기화와 인증 서비스 기동이 멈추고, 인증서가 없으면 Kafka가 뜨지 않는다.
5. 시작 클래스 · 설정 파일 · Dockerfile은 아직 없다. 서비스의 첫 태스크가 만든다. 의존성은 서비스의 `build.gradle`에 버전 없이 적는다.

## 일하는 법

문서 레포 [깃허브 운영 규칙](https://github.com/SkshieldusRookies06Final/Document/blob/main/%EA%B9%83%ED%97%88%EB%B8%8C_%EC%9A%B4%EC%98%81_%EA%B7%9C%EC%B9%99.md)에서 이 레포에 닿는 것만 옮겼다. 규칙이 바뀌면 문서 레포가 맞다.

### 설계 문서
- 이 레포에 두지 않는다. 같은 폴더에 [문서 레포](https://github.com/SkshieldusRookies06Final/Document)와 이 레포를 나란히 받아(`폴더/Document` · `폴더/backend`) 읽는다. 정본은 문서 레포 하나다.
- 고칠 것이 보이면 이 레포가 아니라 문서 레포에 PR을 낸다.

### 브랜치
| 브랜치 | 무엇 | 어디서 만들고 어디로 합치나 |
|---|---|---|
| `main` | 배포할 것 | 통합 날의 `develop` · `hotfix/*`만 들어온다. 팀장이 승인하고 합친다(ADR-162) |
| `develop` | 다음 배포에 들어갈 것 | 스토리 브랜치 · `fix/*` · `hotfix/*`가 들어온다 |
| `feature/G-00a-이름` | 스토리 하나(스토리 브랜치, 예: `feature/G-06a-detect-engine`). 그 스토리의 태스크를 여기에 바로 커밋한다. 이 레포에 그 스토리의 태스크가 있으면 만들고, 다른 레포에도 같은 이름으로 만든다(ADR-160) | `develop`에서 만들어 `develop`으로. 스토리가 닫히면 걸치는 레포끼리 같은 날 합치고 지운다 |
| `fix/G00-T-000-영문-이름` | 통합에서 나온 버그 | `develop`에서 만들어 `develop`으로 |
| `hotfix/G00-T-000-영문-이름` | 배포된 것의 급한 버그 | `main`에서 만들어 `main`과 `develop`으로 |

`release/*`는 두지 않는다(ADR-159). 태스크마다 브랜치 · PR을 만들지 않는다(ADR-158).

- 스토리 브랜치 이름은 태스크 파일 머리 줄의 "브랜치"에 적힌 그대로 쓴다. 기능 이름의 표는 [깃허브 운영 규칙](https://github.com/SkshieldusRookies06Final/Document/blob/main/%EA%B9%83%ED%97%88%EB%B8%8C_%EC%9A%B4%EC%98%81_%EA%B7%9C%EC%B9%99.md) 2절에 있다.
- 자기 파트 폴더 밖은 태스크 `수정 허용`에 있는 경로만 고친다. 올리기 전에 `node seams/check-scope.mjs G00-T-000 origin/develop`으로 본다. 옆의 `Document`에서 태스크 파일을 읽는다. 자동 검사(`develop` · `main`으로 가는 PR에서만 돈다)는 PR의 커밋 제목에서 `[G00-T-000]`을 모아 같은 것을 본다.
- 수집 · 스트림 · 탐지 · 백엔드 파트와, 컴포즈 · DB 초기화를 고치는 인프라 담당이 이 레포를 같이 쓴다. 파트는 브랜치가 아니라 태스크 파일의 담당으로 가른다.
- 같이 고치는 파일(`infra/docker-compose.yml` · `tests/acceptance/conftest.py` · `.env.example`)은 자기 서비스의 블록 · 줄만 더하고 남의 블록은 고치지 않는다. `develop`에 먼저 들어간 것과 충돌하면 스토리 브랜치에 `develop`을 합쳐(`git merge origin/develop`) 맞춘다. 올린 스토리 브랜치는 rebase하지 않는다.
- 서비스 태스크는 서비스 코드와 인수 시험(`tests/acceptance/`)을 같은 스토리 브랜치에 넣는다.
- 공유 파일을 고친 PR도 승인은 같은 스토리의 다른 사람 한 명이다(ADR-164). 컴포즈 파일 검사는 자동 검사가 한다.
- 스토리의 태스크 `수정 허용`에 `web/`이 같이 있으면 그 부분은 frontend 레포에 같은 이름의 스토리 브랜치를 만들어 커밋한다.
- `main` · `develop`에는 직접 push하지 않는다. 다른 스토리의 브랜치에도 push하지 않는다.

### 태스크 하나를 끝내는 길
```
# 브랜치 이름은 태스크 파일의 "브랜치"를 그대로 쓴다
git fetch origin
git checkout feature/G-02c-login                     # 스토리 브랜치가 있을 때
git checkout -b feature/G-02c-login origin/develop   # 없을 때 — 그 스토리의 첫 태스크를 맡은 사람이 만든다
# 고치고 커밋한다 — 제목 앞에 [G02c-T-001]
git pull --rebase origin feature/G-02c-login         # 같은 브랜치의 남의 커밋을 받는다
git push -u origin feature/G-02c-login
```
- 태스크 PR은 없다. 커밋을 올리면 Redmine 태스크 일감을 닫는다.
- rebase는 아직 올리지 않은 자기 커밋에만 한다. 올린 커밋(`main` · `develop` · 스토리 브랜치)은 rebase · squash · 강제 push로 바꾸지 않는다 — 같은 브랜치를 쓰는 사람의 커밋이 사라진다.

### 스토리를 닫는 길
- 스토리의 태스크가 다 끝나면 `feature/G-02c-login` → `develop` PR을 낸다. 스토리가 다른 레포에 걸치면 그 레포에서도 같은 날 낸다.
- 같은 스토리의 다른 사람 한 명이 승인하고 스토리 담당이 merge commit으로 합친다(squash · rebase로 합치지 않는다 — 태스크 커밋의 `[G00-T-000]`이 남아야 한다). 혼자 하는 스토리면 다른 스토리의 한 명. 리뷰하는 사람은 커밋을 `[G00-T-000]`별로 본다.
- 합칠 때 커밋 메시지 끝에 `refs #일감번호`(Redmine 스토리 일감)를 적는다. 합치면 스토리 브랜치를 지운다.
- 스토리가 여러 주에 걸치면 매주 통합 뒤에 스토리 브랜치에 `develop`을 `--no-ff`로 합쳐 들인다.

### 통합 · 배포
- 통합 날(마지막 작업일 오후)에는 `develop`에 새 PR을 넣지 않고 핵심 경로를 확인한다. 버그는 `develop`에서 `fix/G00-T-000-영문-이름`을 만들어 고치고 `develop`으로 PR을 낸다.
- 통과하면 `develop` → `main` PR을 팀장이 승인하고 합친다(ADR-162). 태그 `S00`(스프린트 번호)을 붙인다. 레포 넷 모두 같은 태그를 붙인다.
- 급한 버그는 `main`에서 `hotfix/…`를 만들어 `main`으로 PR을 낸다. 팀장이 합친 뒤 같은 것을 `develop`에도 합친다.
- `main`에 들어가면 서비스 · Spark 작업의 이미지를 만들어 ECR에 올린다. 클러스터 배포는 infra 레포가 한다(ADR-161).

### 커밋 메시지
```
[G02c-T-001] 무엇을 하는지 50자 안 — 명사형 끝(추가 · 수정 · 삭제 · 변경)

어떻게보다 왜를 쓴다. 한 줄 72자 안.

스토리: G-02c
refs #일감번호
```
- 커밋 메시지의 설명은 한국어로 쓴다. 영어는 브랜치 이름과 접두어(`docs:` · `chore:`)만 쓴다. "수정" · "고침"만 쓰지 않는다.
- 태스크에 속하지 않는 커밋은 제목 앞에 README · 문서는 `docs:`, `.gitignore` · 레포 설정 · 빌드 설정은 `chore:`를 붙이고 `스토리:` 줄은 쓰지 않는다 — 예: `docs: 처음 받았을 때 절 추가`.
- 태스크 하나는 되도록 커밋 하나다. 나눠도 커밋마다 같은 `[G00-T-000]`을 붙인다 — 자동 검사가 이것으로 태스크를 찾는다.
- `refs #일감번호`는 Redmine 태스크 일감 번호다. 일감은 커밋으로 닫지 않는다(`fixes`를 쓰지 않는다) — 담당이 닫는다.

### 처음 한 번 할 일 (레포 관리자)
- [ ] `develop`을 `main`에서 만든다
- [ ] `main` · `develop` 브랜치 보호 — PR 필수 · 승인 1명 · 자동 검사 통과 · 강제 push 금지
- [ ] PR을 합치는 방식은 merge commit만 남긴다(squash merging · rebase merging을 끈다)
- [ ] `main`은 합칠 수 있는 사람을 팀장 한 명으로 제한한다(ADR-162)
- [ ] 기본 브랜치를 `develop`으로 바꾼다
- [ ] 이미지 워크플로는 `main`의 push에만, 자동 검사 워크플로는 `develop` · `main`으로 가는 PR과 그 push에 건다
- [ ] 팀원 모두에게 쓰기 권한(Write)을 준다. fork하지 않는다

## 이 레포를 고치는 태스크

태스크 `수정 허용` 경로의 첫 폴더로 골랐다(ADR-154). 문서 레포 main 기준이다(2026-12-14). 태스크가 늘거나 경로가 채워지면 이 표를 다시 만든다 — 그때까지는 문서 레포의 `docs/tasks/`가 맞다.

| 태스크 | 스토리 | 커밋하는 레포 |
|---|---|---|
| [G02a-T-001](https://github.com/SkshieldusRookies06Final/Document/blob/main/docs/tasks/G02-Task/G02a-T-001-%ED%85%8C%EC%9D%B4%EB%B8%94%EA%B3%BC-%ED%82%A4.md) | G-02a | backend |
| [G02a-T-002](https://github.com/SkshieldusRookies06Final/Document/blob/main/docs/tasks/G02-Task/G02a-T-002-%EA%B0%80%EC%9E%85-API.md) | G-02a | backend |
| [G02a-T-003](https://github.com/SkshieldusRookies06Final/Document/blob/main/docs/tasks/G02-Task/G02a-T-003-%EA%B0%80%EC%9E%85-%ED%99%94%EB%A9%B4.md) | G-02a | frontend + backend — 레포마다 같은 이름의 스토리 브랜치에 커밋 |
| [G02a-T-004](https://github.com/SkshieldusRookies06Final/Document/blob/main/docs/tasks/G02-Task/G02a-T-004-%EA%B2%8C%EC%9D%B4%ED%8A%B8%EC%9B%A8%EC%9D%B4-%EA%B2%BD%EB%A1%9C.md) | G-02a | backend |
| [G02b-T-001](https://github.com/SkshieldusRookies06Final/Document/blob/main/docs/tasks/G02-Task/G02b-T-001-%EA%B0%80%EC%9E%85-%EA%B1%B0%EC%A0%88.md) | G-02b | backend |
| [G02b-T-002](https://github.com/SkshieldusRookies06Final/Document/blob/main/docs/tasks/G02-Task/G02b-T-002-%EA%B0%80%EC%9E%85-%EC%8B%9C%EB%8F%84-%EC%A0%9C%ED%95%9C.md) | G-02b | backend |
| [G02c-T-001](https://github.com/SkshieldusRookies06Final/Document/blob/main/docs/tasks/G02-Task/G02c-T-001-%EB%A1%9C%EA%B7%B8%EC%9D%B8-API.md) | G-02c | backend |
| [G02d-T-001](https://github.com/SkshieldusRookies06Final/Document/blob/main/docs/tasks/G02-Task/G02d-T-001-%EA%B2%8C%EC%9D%B4%ED%8A%B8%EC%9B%A8%EC%9D%B4.md) | G-02d | backend |
| [G04a-T-001](https://github.com/SkshieldusRookies06Final/Document/blob/main/docs/tasks/G04-Task/G04a-T-001-Kafka%EB%A1%9C-%EB%B3%B4%EB%82%B4%EA%B8%B0.md) | G-04a | backend (수정 허용 경로가 아직 없어 파트로 넣음) |
| [G04a-T-002](https://github.com/SkshieldusRookies06Final/Document/blob/main/docs/tasks/G04-Task/G04a-T-002-%EB%A1%9C%EA%B7%B8-%EA%B7%B8%EB%A3%B9-%EC%9D%BD%EA%B8%B0.md) | G-04a | backend (수정 허용 경로가 아직 없어 파트로 넣음) |
| [G04a-T-003](https://github.com/SkshieldusRookies06Final/Document/blob/main/docs/tasks/G04-Task/G04a-T-003-%EC%A0%95%EA%B7%9C%ED%99%94-%ED%9D%90%EB%A6%84.md) | G-04a | backend (수정 허용 경로가 아직 없어 파트로 넣음) |
| [G04a-T-004](https://github.com/SkshieldusRookies06Final/Document/blob/main/docs/tasks/G04-Task/G04a-T-004-%ED%95%84%EB%93%9C-%EC%98%AE%EA%B8%B0%EA%B8%B0.md) | G-04a | backend (수정 허용 경로가 아직 없어 파트로 넣음) |
| [G04a-T-005](https://github.com/SkshieldusRookies06Final/Document/blob/main/docs/tasks/G04-Task/G04a-T-005-%EB%B3%B4%EC%95%88-%EA%B7%B8%EB%A3%B9-%ED%8F%AC%ED%8A%B8.md) | G-04a | backend (수정 허용 경로가 아직 없어 파트로 넣음) |
| [G04a-T-006](https://github.com/SkshieldusRookies06Final/Document/blob/main/docs/tasks/G04-Task/G04a-T-006-CloudTrail-%EC%B6%94%EC%A0%81.md) | G-04a | backend (수정 허용 경로가 아직 없어 파트로 넣음) |
| [G04b-T-001](https://github.com/SkshieldusRookies06Final/Document/blob/main/docs/tasks/G04-Task/G04b-T-001-DLQ-%EA%B0%88%EB%9E%98.md) | G-04b | backend (수정 허용 경로가 아직 없어 파트로 넣음) |
| [G04b-T-002](https://github.com/SkshieldusRookies06Final/Document/blob/main/docs/tasks/G04-Task/G04b-T-002-%EA%B0%92-%EA%B2%80%EC%82%AC.md) | G-04b | backend (수정 허용 경로가 아직 없어 파트로 넣음) |
| [G04c-T-001](https://github.com/SkshieldusRookies06Final/Document/blob/main/docs/tasks/G04-Task/G04c-T-001-%EC%B4%88%EA%B8%B0-%EB%8D%B0%EC%9D%B4%ED%84%B0.md) | G-04c | backend (수정 허용 경로가 아직 없어 파트로 넣음) |
| [G04c-T-002](https://github.com/SkshieldusRookies06Final/Document/blob/main/docs/tasks/G04-Task/G04c-T-002-%EB%B3%B4%EA%B0%95-%EC%A1%B0%ED%9A%8C.md) | G-04c | backend (수정 허용 경로가 아직 없어 파트로 넣음) |
| [G04c-T-003](https://github.com/SkshieldusRookies06Final/Document/blob/main/docs/tasks/G04-Task/G04c-T-003-%EC%A1%B0%ED%9A%8C-%EC%8B%A4%ED%8C%A8.md) | G-04c | backend (수정 허용 경로가 아직 없어 파트로 넣음) |
| [G05a-T-001](https://github.com/SkshieldusRookies06Final/Document/blob/main/docs/tasks/G05-Task/G05a-T-001-%EC%83%89%EC%9D%B8-%ED%8B%80.md) | G-05a | backend (수정 허용 경로가 아직 없어 파트로 넣음) |
| [G05a-T-002](https://github.com/SkshieldusRookies06Final/Document/blob/main/docs/tasks/G05-Task/G05a-T-002-%EC%A0%81%EC%9E%AC-%ED%9D%90%EB%A6%84.md) | G-05a | backend (수정 허용 경로가 아직 없어 파트로 넣음) |
| [G05a-T-003](https://github.com/SkshieldusRookies06Final/Document/blob/main/docs/tasks/G05-Task/G05a-T-003-%EC%9C%A0%EC%8B%A4-%EB%8C%80%EC%A1%B0.md) | G-05a | backend (수정 허용 경로가 아직 없어 파트로 넣음) |
| [G05b-T-001](https://github.com/SkshieldusRookies06Final/Document/blob/main/docs/tasks/G05-Task/G05b-T-001-%EA%B1%B0%EB%B6%80%EB%90%9C-%EC%9D%B4%EB%B2%A4%ED%8A%B8.md) | G-05b | backend (수정 허용 경로가 아직 없어 파트로 넣음) |
| [G05b-T-002](https://github.com/SkshieldusRookies06Final/Document/blob/main/docs/tasks/G05-Task/G05b-T-002-%EC%9D%B4%EC%96%B4-%EB%84%A3%EA%B8%B0.md) | G-05b | backend (수정 허용 경로가 아직 없어 파트로 넣음) |
| [G05b-T-003](https://github.com/SkshieldusRookies06Final/Document/blob/main/docs/tasks/G05-Task/G05b-T-003-%EC%98%A4%EB%9E%98%EB%90%9C-%EC%83%89%EC%9D%B8.md) | G-05b | backend (수정 허용 경로가 아직 없어 파트로 넣음) |
| [G06a-T-001](https://github.com/SkshieldusRookies06Final/Document/blob/main/docs/tasks/G06-Task/G06a-T-001.md) | G-06a | backend (수정 허용 경로가 아직 없어 파트로 넣음) |
| [G06a-T-002](https://github.com/SkshieldusRookies06Final/Document/blob/main/docs/tasks/G06-Task/G06a-T-002.md) | G-06a | backend (수정 허용 경로가 아직 없어 파트로 넣음) |
| [G06a-T-003](https://github.com/SkshieldusRookies06Final/Document/blob/main/docs/tasks/G06-Task/G06a-T-003.md) | G-06a | backend (수정 허용 경로가 아직 없어 파트로 넣음) |
| [G06a-T-004](https://github.com/SkshieldusRookies06Final/Document/blob/main/docs/tasks/G06-Task/G06a-T-004.md) | G-06a | backend (수정 허용 경로가 아직 없어 파트로 넣음) |
| [G06b-T-001](https://github.com/SkshieldusRookies06Final/Document/blob/main/docs/tasks/G06-Task/G06b-T-001.md) | G-06b | backend (수정 허용 경로가 아직 없어 파트로 넣음) |
| [G06b-T-002](https://github.com/SkshieldusRookies06Final/Document/blob/main/docs/tasks/G06-Task/G06b-T-002.md) | G-06b | backend (수정 허용 경로가 아직 없어 파트로 넣음) |
| [G06b-T-003](https://github.com/SkshieldusRookies06Final/Document/blob/main/docs/tasks/G06-Task/G06b-T-003.md) | G-06b | backend (수정 허용 경로가 아직 없어 파트로 넣음) |
| [G06b-T-004](https://github.com/SkshieldusRookies06Final/Document/blob/main/docs/tasks/G06-Task/G06b-T-004.md) | G-06b | backend (수정 허용 경로가 아직 없어 파트로 넣음) |
| [G07a-T-001](https://github.com/SkshieldusRookies06Final/Document/blob/main/docs/tasks/G07-Task/G07a-T-001-%EC%95%8C%EB%A6%BC-%ED%85%8C%EC%9D%B4%EB%B8%94.md) | G-07a | backend |
| [G07a-T-002](https://github.com/SkshieldusRookies06Final/Document/blob/main/docs/tasks/G07-Task/G07a-T-002-%EC%95%8C%EB%A6%BC-%EC%A0%80%EC%9E%A5.md) | G-07a | backend |
| [G07a-T-003](https://github.com/SkshieldusRookies06Final/Document/blob/main/docs/tasks/G07-Task/G07a-T-003-%EC%8B%9C%ED%97%98-%EB%8F%84%EC%9A%B0%EB%AF%B8.md) | G-07a | backend |
| [G07b-T-001](https://github.com/SkshieldusRookies06Final/Document/blob/main/docs/tasks/G07-Task/G07b-T-001-%ED%98%95%EC%8B%9D-%EA%B2%80%EC%82%AC.md) | G-07b | backend |
| [G07b-T-002](https://github.com/SkshieldusRookies06Final/Document/blob/main/docs/tasks/G07-Task/G07b-T-002-%EB%8B%A4%EC%8B%9C-%EC%8B%9C%EB%8F%84.md) | G-07b | backend |
| [G07b-T-003](https://github.com/SkshieldusRookies06Final/Document/blob/main/docs/tasks/G07-Task/G07b-T-003-%EC%B2%B4%ED%81%AC%ED%8F%AC%EC%9D%B8%ED%8A%B8.md) | G-07b | backend |
| [G07c-T-001](https://github.com/SkshieldusRookies06Final/Document/blob/main/docs/tasks/G07-Task/G07c-T-001-%EC%95%8C%EB%A6%BC-%EC%84%9C%EB%B9%84%EC%8A%A4-%EB%BC%88%EB%8C%80.md) | G-07c | backend |
| [G07c-T-002](https://github.com/SkshieldusRookies06Final/Document/blob/main/docs/tasks/G07-Task/G07c-T-002-%EB%AA%A9%EB%A1%9D-API.md) | G-07c | backend |
| [G07c-T-003](https://github.com/SkshieldusRookies06Final/Document/blob/main/docs/tasks/G07-Task/G07c-T-003-%EB%AA%A9%EB%A1%9D-%EA%B1%B0%EB%A5%B4%EA%B8%B0.md) | G-07c | backend |
| [G07c-T-004](https://github.com/SkshieldusRookies06Final/Document/blob/main/docs/tasks/G07-Task/G07c-T-004-%EC%9A%94%EC%95%BD-API.md) | G-07c | backend |
| [G07d-T-001](https://github.com/SkshieldusRookies06Final/Document/blob/main/docs/tasks/G07-Task/G07d-T-001-%EB%AA%A9%EB%A1%9D-%EC%98%A4%EB%A5%98.md) | G-07d | backend |
| [G07e-T-001](https://github.com/SkshieldusRookies06Final/Document/blob/main/docs/tasks/G07-Task/G07e-T-001-%EC%8A%A4%ED%8A%B8%EB%A6%BC-API.md) | G-07e | backend |
| [G14a-T-001](https://github.com/SkshieldusRookies06Final/Document/blob/main/docs/tasks/G14-Task/G14a-T-001.md) | G-14a | backend |
| [G14a-T-002](https://github.com/SkshieldusRookies06Final/Document/blob/main/docs/tasks/G14-Task/G14a-T-002.md) | G-14a | backend (수정 허용 경로가 아직 없어 파트로 넣음) |
| [G14b-T-001](https://github.com/SkshieldusRookies06Final/Document/blob/main/docs/tasks/G14-Task/G14b-T-001.md) | G-14b | backend (수정 허용 경로가 아직 없어 파트로 넣음) |
| [G14b-T-002](https://github.com/SkshieldusRookies06Final/Document/blob/main/docs/tasks/G14-Task/G14b-T-002.md) | G-14b | backend (수정 허용 경로가 아직 없어 파트로 넣음) |
| [G15a-T-001](https://github.com/SkshieldusRookies06Final/Document/blob/main/docs/tasks/G15-Task/G15a-T-001-%ED%8C%8C%EC%9D%BC-%ED%91%9C.md) | G-15a | backend (수정 허용 경로가 아직 없어 파트로 넣음) |
| [G15a-T-002](https://github.com/SkshieldusRookies06Final/Document/blob/main/docs/tasks/G15-Task/G15a-T-002-%EC%8B%9C%EA%B0%81-%EB%B0%94%EA%BF%94-%EB%B3%B4%EB%82%B4%EA%B8%B0.md) | G-15a | backend (수정 허용 경로가 아직 없어 파트로 넣음) |
| [G15a-T-003](https://github.com/SkshieldusRookies06Final/Document/blob/main/docs/tasks/G15-Task/G15a-T-003-%EA%B3%84%EC%A0%95-%EB%B0%94%EA%BE%B8%EA%B8%B0.md) | G-15a | backend (수정 허용 경로가 아직 없어 파트로 넣음) |
| [G15b-T-001](https://github.com/SkshieldusRookies06Final/Document/blob/main/docs/tasks/G15-Task/G15b-T-001-%EA%B2%80%EC%A6%9D-%EB%8D%B0%EC%9D%B4%ED%84%B0.md) | G-15b | backend (수정 허용 경로가 아직 없어 파트로 넣음) |
| [G15b-T-002](https://github.com/SkshieldusRookies06Final/Document/blob/main/docs/tasks/G15-Task/G15b-T-002-%EB%8B%A4%EC%8B%9C-%EC%8B%9C%EC%9E%91.md) | G-15b | backend (수정 허용 경로가 아직 없어 파트로 넣음) |
| [G15b-T-003](https://github.com/SkshieldusRookies06Final/Document/blob/main/docs/tasks/G15-Task/G15b-T-003-%ED%81%B4%EB%9D%BC%EC%9A%B0%EB%93%9C-%ED%99%95%EC%9D%B8.md) | G-15b | backend (수정 허용 경로가 아직 없어 파트로 넣음) |
| [G17a-T-001](https://github.com/SkshieldusRookies06Final/Document/blob/main/docs/tasks/G17-Task/G17a-T-001-%EB%A1%9C%EA%B7%B8-%ED%95%84%EB%93%9C-%ED%99%95%EC%9D%B8.md) | G-17a | backend (수정 허용 경로가 아직 없어 파트로 넣음) |
| [G17a-T-002](https://github.com/SkshieldusRookies06Final/Document/blob/main/docs/tasks/G17-Task/G17a-T-002-%EA%B3%B5%EA%B2%A9-%EA%B7%9C%EC%B9%99-%EB%93%B1%EB%A1%9D.md) | G-17a | backend (수정 허용 경로가 아직 없어 파트로 넣음) |
| [G17a-T-003](https://github.com/SkshieldusRookies06Final/Document/blob/main/docs/tasks/G17-Task/G17a-T-003-%EC%A0%95%EC%83%81-%EB%B3%80%ED%98%95-%EA%B2%AC%EB%B3%B8.md) | G-17a | backend (수정 허용 경로가 아직 없어 파트로 넣음) |
| [G17a-T-004](https://github.com/SkshieldusRookies06Final/Document/blob/main/docs/tasks/G17-Task/G17a-T-004-%EB%88%84%EB%9D%BD-%EB%B0%98%EB%B3%B5-%EA%B2%80%EC%A6%9D.md) | G-17a | backend (수정 허용 경로가 아직 없어 파트로 넣음) |
| [G17b-T-001](https://github.com/SkshieldusRookies06Final/Document/blob/main/docs/tasks/G17-Task/G17b-T-001-%EC%B0%A8%EB%8B%A8-%EC%9E%AC%EC%A0%91%EA%B7%BC-%EA%B7%9C%EC%B9%99.md) | G-17b | backend (수정 허용 경로가 아직 없어 파트로 넣음) |
| [G17b-T-002](https://github.com/SkshieldusRookies06Final/Document/blob/main/docs/tasks/G17-Task/G17b-T-002-%EC%A0%95%EC%83%81-%EB%A1%9C%EA%B7%B8-%EA%B2%80%EC%A6%9D.md) | G-17b | backend (수정 허용 경로가 아직 없어 파트로 넣음) |
| [G18-T-001](https://github.com/SkshieldusRookies06Final/Document/blob/main/docs/tasks/G18-Task/G18-T-001-%EC%8B%A4%ED%96%89-%EC%82%AC%EC%A0%84%EA%B2%80%EC%82%AC.md) | G-18 | backend (수정 허용 경로가 아직 없어 파트로 넣음) |
| [G18-T-002](https://github.com/SkshieldusRookies06Final/Document/blob/main/docs/tasks/G18-Task/G18-T-002-%EC%9A%94%EC%B2%AD-%EC%86%8D%EB%8F%84-%EC%A0%9C%EC%96%B4.md) | G-18 | backend (수정 허용 경로가 아직 없어 파트로 넣음) |
| [G18-T-003](https://github.com/SkshieldusRookies06Final/Document/blob/main/docs/tasks/G18-Task/G18-T-003-%EA%B8%B0%EB%B2%95-%EA%B8%B0%EB%8C%80%EA%B7%9C%EC%B9%99-%EB%A7%A4%ED%95%91.md) | G-18 | backend (수정 허용 경로가 아직 없어 파트로 넣음) |
| [G18-T-004](https://github.com/SkshieldusRookies06Final/Document/blob/main/docs/tasks/G18-Task/G18-T-004-%EA%B2%80%EC%A6%9D%EB%8D%B0%EC%9D%B4%ED%84%B0-%EA%B8%B0%EB%A1%9D.md) | G-18 | backend (수정 허용 경로가 아직 없어 파트로 넣음) |
| [G18-T-005](https://github.com/SkshieldusRookies06Final/Document/blob/main/docs/tasks/G18-Task/G18-T-005-%ED%81%B4%EB%9D%BC%EC%9A%B0%EB%93%9C-%ED%86%B5%ED%95%A9%EC%8B%9C%ED%97%98.md) | G-18 | backend (수정 허용 경로가 아직 없어 파트로 넣음) |
| [G19a-T-001](https://github.com/SkshieldusRookies06Final/Document/blob/main/docs/tasks/G19-Task/G19a-T-001-%23Uc0c1%23Uc138-API.md) | G-19a | backend |
| [G19a-T-001](https://github.com/SkshieldusRookies06Final/Document/blob/main/docs/tasks/G19-Task/G19a-T-001-%EC%83%81%EC%84%B8-API.md) | G-19a | backend |
| [G19b-T-001](https://github.com/SkshieldusRookies06Final/Document/blob/main/docs/tasks/G19-Task/G19b-T-001-%ED%99%95%EC%9D%B8-API.md) | G-19b | backend |
| [G19c-T-001](https://github.com/SkshieldusRookies06Final/Document/blob/main/docs/tasks/G19-Task/G19c-T-001-%EC%A2%85%EA%B2%B0-API.md) | G-19c | backend |
| [G19d-T-001](https://github.com/SkshieldusRookies06Final/Document/blob/main/docs/tasks/G19-Task/G19d-T-001-%EC%A2%85%EA%B2%B0-%EA%B1%B0%EC%A0%88.md) | G-19d | backend |
| [G21a-T-001](https://github.com/SkshieldusRookies06Final/Document/blob/main/docs/tasks/G21-Task/G21a-T-001.md) | G-21a | backend |
| [G21a-T-002](https://github.com/SkshieldusRookies06Final/Document/blob/main/docs/tasks/G21-Task/G21a-T-002.md) | G-21a | backend |
| [G21b-T-001](https://github.com/SkshieldusRookies06Final/Document/blob/main/docs/tasks/G21-Task/G21b-T-001.md) | G-21b | backend |
| [G21c-T-001](https://github.com/SkshieldusRookies06Final/Document/blob/main/docs/tasks/G21-Task/G21c-T-001.md) | G-21c | backend |
| [G21c-T-002](https://github.com/SkshieldusRookies06Final/Document/blob/main/docs/tasks/G21-Task/G21c-T-002.md) | G-21c | backend |
| [G21d-T-001](https://github.com/SkshieldusRookies06Final/Document/blob/main/docs/tasks/G21-Task/G21d-T-001.md) | G-21d | backend |
| [G23a-T-001](https://github.com/SkshieldusRookies06Final/Document/blob/main/docs/tasks/G23-Task/G23a-T-001-S3-%EC%B2%B4%ED%81%AC%ED%8F%AC%EC%9D%B8%ED%8A%B8-%ED%99%98%EA%B2%BD.md) | G-23a | backend (수정 허용 경로가 아직 없어 파트로 넣음) |
| [G23a-T-002](https://github.com/SkshieldusRookies06Final/Document/blob/main/docs/tasks/G23-Task/G23a-T-002-%EC%B2%B4%ED%81%AC%ED%8F%AC%EC%9D%B8%ED%8A%B8-%EC%A0%80%EC%9E%A5-%EB%B3%B5%EA%B5%AC.md) | G-23a | backend (수정 허용 경로가 아직 없어 파트로 넣음) |
| [G23a-T-003](https://github.com/SkshieldusRookies06Final/Document/blob/main/docs/tasks/G23-Task/G23a-T-003-%EC%A0%80%EC%9E%A5-%EC%8B%A4%ED%8C%A8-%EB%B3%B5%EA%B5%AC.md) | G-23a | backend (수정 허용 경로가 아직 없어 파트로 넣음) |
| [G23a-T-004](https://github.com/SkshieldusRookies06Final/Document/blob/main/docs/tasks/G23-Task/G23a-T-004-%EC%84%9C%EB%B2%84-%EC%9E%AC%EC%83%9D%EC%84%B1-%EA%B2%80%EC%A6%9D.md) | G-23a | backend (수정 허용 경로가 아직 없어 파트로 넣음) |
| [G23a-T-005](https://github.com/SkshieldusRookies06Final/Document/blob/main/docs/tasks/G23-Task/G23a-T-005-%EB%8F%99%EC%9D%BC%EC%8B%9C%EA%B0%81-%EC%A7%80%EC%97%B0-%EA%B2%80%EC%A6%9D.md) | G-23a | backend (수정 허용 경로가 아직 없어 파트로 넣음) |
| [G23b-T-001](https://github.com/SkshieldusRookies06Final/Document/blob/main/docs/tasks/G23-Task/G23b-T-001-%EC%A1%B0%ED%9A%8C-%EC%A0%84%EC%86%A1-%EC%9E%A5%EC%95%A0-%EA%B2%80%EC%A6%9D.md) | G-23b | backend (수정 허용 경로가 아직 없어 파트로 넣음) |
| [G23b-T-002](https://github.com/SkshieldusRookies06Final/Document/blob/main/docs/tasks/G23-Task/G23b-T-002-%ED%86%A0%ED%94%BD-%EC%84%A4%EC%A0%95-%EC%98%A4%EB%A5%98.md) | G-23b | backend (수정 허용 경로가 아직 없어 파트로 넣음) |
| [G23b-T-003](https://github.com/SkshieldusRookies06Final/Document/blob/main/docs/tasks/G23-Task/G23b-T-003-%EC%98%81%EA%B5%AC%EC%98%A4%EB%A5%98-DLQ-%EA%B2%80%EC%A6%9D.md) | G-23b | backend (수정 허용 경로가 아직 없어 파트로 넣음) |
| [G23b-T-004](https://github.com/SkshieldusRookies06Final/Document/blob/main/docs/tasks/G23-Task/G23b-T-004-%EC%9C%A0%EC%8B%A4-%EB%8C%80%EC%A1%B0-%EC%8A%A4%ED%81%AC%EB%A6%BD%ED%8A%B8.md) | G-23b | backend (수정 허용 경로가 아직 없어 파트로 넣음) |
| [G23b-T-005](https://github.com/SkshieldusRookies06Final/Document/blob/main/docs/tasks/G23-Task/G23b-T-005-%EC%9E%AC%EC%A0%84%EC%86%A1-%ED%86%B5%ED%95%A9%EA%B2%80%EC%A6%9D.md) | G-23b | backend (수정 허용 경로가 아직 없어 파트로 넣음) |
| [G28-T-001](https://github.com/SkshieldusRookies06Final/Document/blob/main/docs/tasks/G28-Task/G28-T-001-%EC%B4%88%EC%95%88-API-%EB%BC%88%EB%8C%80.md) | G-28 | backend |
| [G28-T-002](https://github.com/SkshieldusRookies06Final/Document/blob/main/docs/tasks/G28-Task/G28-T-002-LLM-%EB%8C%80%EC%97%AD.md) | G-28 | backend |
| [G28-T-003](https://github.com/SkshieldusRookies06Final/Document/blob/main/docs/tasks/G28-Task/G28-T-003-LLM-%ED%98%B8%EC%B6%9C.md) | G-28 | backend |
