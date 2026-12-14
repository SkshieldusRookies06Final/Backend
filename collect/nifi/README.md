# NiFi 흐름

- 흐름은 둘이다: 정규화(raw 토픽 → 정규화 토픽, 실패는 정규화 전 DLQ) · 적재(정규화 토픽 → Elasticsearch, 실패는 정규화 후 DLQ).
- 수신 흐름(ListenHTTP)은 두지 않는다.
- 흐름 정의 파일을 `flows/`에 둔다. 규칙은 문서 레포 [`docs/spec/02-1_EventSchema.md`](https://github.com/SkshieldusRookies06Final/Document/blob/main/docs/spec/02-1_EventSchema.md) · [`docs/spec/02-2_Topics.md`](https://github.com/SkshieldusRookies06Final/Document/blob/main/docs/spec/02-2_Topics.md).
