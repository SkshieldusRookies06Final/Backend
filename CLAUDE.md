# backend에서 일하는 법

@../Document/깃허브_운영_규칙.md

git · 브랜치 · 커밋 · 올리기 전 검사의 규칙은 위 문서(문서 레포의 `깃허브_운영_규칙.md`)가 정본이다. 설계는 `../Document/docs/spec/`, 태스크의 범위와 수용 기준은 `../Document/docs/tasks/`에서 읽는다.

- `../Document`가 없으면 알리고 멈춘다. 시작할 때 `git -C ../Document fetch` 뒤 `git -C ../Document status -sb`로 뒤처졌는지 보고, 뒤처졌으면 pull하라고 알린다.

## Claude만 지키는 것
- git은 조회만 한다 — `status` · `diff` · `log` · `show` · `fetch`. 커밋 · push · pull · 브랜치 · 병합 · stash · reset · PR은 사람이 한다. 해 달라고 해도 하지 않고, 바뀐 파일 · 검사 결과 · 커밋 메시지 · 칠 명령을 적어 넘긴다.
- `.env*` · `*.pem` · `*.key` · `kubeconfig*` · `*.tfvars` · `*.tfstate`는 읽지 않는다.
- `aws` · `terraform plan/apply/destroy` · `kubectl` · `helm` · `eksctl`은 실행하지 않는다. 명령을 적어 넘긴다.
- Redmine 일감을 만들거나 바꾸지 않는다.
- 태스크 번호를 모르면 묻는다. 정본에 없는 이름 · 값은 짓지 않고 묻는다. 문서끼리 어긋나면 정하지 않고 알린다.
- 돌리지 않은 검사를 통과했다고 하지 않는다. 시험의 기대값을 바꾸거나 skip해서 통과시키지 않는다.
- 결론 먼저, 확인한 것 · 추정 · 확인하지 않은 것을 갈라 보고한다.

## 이 레포만의 것
- 같이 쓰는 파일(`infra/docker-compose.yml` · `tests/acceptance/conftest.py` · `.env.example`)은 자기 서비스의 블록 · 줄만 더한다.
- `seams/event-schema.json`은 문서 레포의 사본이다. 여기서 고치지 않는다.
- 서비스는 자기 DB 계정과 테이블만 쓴다(`README.md` 표). 의존성은 서비스의 `build.gradle`에 버전 없이 적는다.
- `docker compose down -v`를 쓰지 않는다. 로컬 DB 볼륨이 지워진다.
- `.env.secrets`가 없어 컴포즈가 멈추면 인프라 담당에게 받으라고 알린다. 값을 지어 넣지 않는다.

## 검사
운영 규칙 4절의 `backend` 행과 `node seams/check-scope.mjs G00-T-000 origin/develop`. 인수 시험 하나만 돌릴 때는 `docker compose -f infra/docker-compose.yml --env-file .env --profile test run --rm test pytest -k <이름>`.
