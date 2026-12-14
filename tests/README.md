# tests — 인수조건 시험

`acceptance/`에 스토리 파일 인수조건 표의 시험(`test_…`)을 둔다. 수집 · 스트림 · 백엔드 파트는 서비스 코드와 같은 스토리 브랜치에 시험을 커밋한다. 프론트 담당도 시험은 이 레포의 같은 이름 스토리 브랜치에 커밋한다(ADR-154).

- 시험은 Python 3 + pytest로 쓴다. 라이브러리는 requests · psycopg2 · bcrypt · PyJWT다(G-02 결정 28).
- 시험은 컴포즈의 `test` 프로필 서비스(시험 컨테이너)가 컴포즈 안쪽 네트워크에서 돌린다. 모두 게이트웨이를 거쳐 부른다(G-02 결정 16).
- 시험 컨테이너(`acceptance/`의 Dockerfile · 실행기)와 `test` 서비스는 G02a-T-004가 만든다(G-02 결정 23).
- 하나만 돌릴 때: `docker compose -f infra/docker-compose.yml --env-file .env --profile test run --rm test pytest -k <이름>`
- 폴더는 서비스마다 나눈다 — `acceptance/auth/` · `acceptance/alert/` · `acceptance/report/`. 공용 도우미는 `acceptance/conftest.py`다.
- 시험 이름은 스토리 파일의 이름을 그대로 쓴다. 새로 짓지 않는다.
