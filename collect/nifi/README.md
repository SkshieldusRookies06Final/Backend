# NiFi 흐름

- 흐름은 둘이다: 정규화(raw 토픽 → 정규화 토픽, 실패는 정규화 전 DLQ) · 적재(정규화 토픽 → Elasticsearch, 실패는 정규화 후 DLQ).
- 수신 흐름(ListenHTTP)은 두지 않는다.
- 흐름 정의 파일을 `flows/`에 둔다. 규칙은 문서 레포 [`docs/spec/02-1_EventSchema.md`](https://github.com/SkshieldusRookies06Final/Document/blob/main/docs/spec/02-1_EventSchema.md) · [`docs/spec/02-2_Topics.md`](https://github.com/SkshieldusRookies06Final/Document/blob/main/docs/spec/02-2_Topics.md).

## web 정규화 (G24-T-002)
`logs.raw.juice`는 처리기 둘이 따로 읽고(`ConsumeKafka juice` → `Normalize web`), 그 뒤의 검사 · 발행 · DLQ는 다른 로그와 같이 쓴다. 소비자 그룹은 `nifi-normalize-web`이다.

| 필드 | 값 |
|---|---|
| `event_id` | SHA-256(`web` · `path` · `offset` · `log`를 줄바꿈으로 이은 것) |
| `@timestamp` | 로그 줄의 시각(UTC). 줄을 읽지 못하면 Fluent Bit이 읽은 시각 |
| `host` · `raw` | `juice-shop` · 로그 줄 그대로 |
| `action` | `POST /rest/user/login`이 401이면 `failure`, 200이면 `success`. 나머지는 비운다 |
| `src_ip` | 로그 줄의 첫 칸. IP가 아니면 비운다 |
| `message` | `{메서드} {주소} · {src_ip} · juice-shop · {action}`(빈 값은 `-`) |

- 이벤트 시각을 읽은 시각으로 두지 않는 이유: 다시 읽으면 달라져서 같은 이벤트가 다른 날짜 색인에 또 들어간다.
- Juice Shop은 `X-Forwarded-For`의 맨 앞 값을 주소로 적는다. 요청하는 쪽이 이 헤더를 꾸미면 `src_ip`도 꾸민 값이 된다. IP가 아닌 값을 보내도 로그인 실패는 남는다.
