# data — PostgreSQL 초기화 파일

`postgres-init/`의 파일은 PostgreSQL 컨테이너가 볼륨이 비어 있을 때 이름 차례로 한 번 돌린다.

- 파일 이름 · 차례 · 만드는 테이블 · 고치는 스토리는 정본에 있다 — [G-01 PostgreSQL 스키마 — 초기화 파일과 차례](https://github.com/SkshieldusRookies06Final/Document/blob/main/docs/spec/G-01_Skeleton.md#postgresql-스키마--초기화-파일과-차례).
- 파일은 그 표의 "고치는 스토리"의 태스크가 만든다. 새 테이블이 필요하면 07 ~ 09 가운데 빈 번호를 쓰고 정본의 표에 한 줄을 더한다.
- `.sh` 파일에는 실행 권한을 준다: `git update-index --chmod=+x data/postgres-init/<파일>.sh`. 줄바꿈은 LF다(`.gitattributes`가 맞춘다).
- 비밀번호는 `.sh` 파일이 `.env.secrets`의 환경 변수로 받는다. `.sql` 파일에 적지 않는다.
- 초기화를 다시 돌리려면 PostgreSQL 볼륨을 지운다. 볼륨이 남아 있으면 파일을 고쳐도 돌지 않는다.
