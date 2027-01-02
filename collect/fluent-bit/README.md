# Fluent Bit

- Juice Shop 서버의 웹 접속 로그를 읽어 수집 엔드포인트로 raw 토픽(`logs.raw.juice`)에 넣는다(kafka 출력 · TLS).
- 설정은 문서 레포 [`docs/spec/G-24_WebLog.md`](https://github.com/SkshieldusRookies06Final/Document/blob/main/docs/spec/G-24_WebLog.md)를 따른다.

| 파일 | 무엇 |
|---|---|
| `fluent-bit.conf` | 입력 · 버퍼 · 출력 설정. 클라우드와 시험이 같은 파일을 쓴다 |
| `docker-compose.yml` | Fluent Bit 5.2.1 컨테이너 |
| `install.sh` | 관제 대상 EC2에 설치하고 시작한다 |
| `test_web_log.sh` | 인수조건 시험. 실제 Kafka(TLS) · Juice Shop을 띄운다 |
| `test_web_normalize.sh` | 정규화 인수조건 시험(G24-T-002). 여기에 NiFi를 더 띄워 정규화 토픽까지 본다. `LOAD=1`이면 Elasticsearch까지 본다. 흐름에 데이터 보강(G-04c)이 있으면 PostgreSQL · Redis도 띄워 자산과 국가까지 본다. 대조는 `check_web_events.py`가 한다 |
| `test_offline.sh` | 설정이 명세대로인지, 설치 스크립트가 실패를 잡는지. Docker가 없어도 된다 |

## 설치
수집 에이전트와 같은 주소와 인증서를 준다. 아침에는 G-10 복원이 끝난 뒤에 한다.
```bash
sudo bash install.sh <NLB 주소> /etc/collector-agent/ca.pem
sudo docker logs --tail 20 zerolog-fluent-bit    # 상태
sudo docker stop zerolog-fluent-bit              # 저녁 백업 전에 멈춘다
```

## 보내는 것
한 메시지가 로그 한 줄이다. 메시지 키와 헤더는 없다.
```json
{"@timestamp": 1798611605.43, "path": "/var/log/juice-shop/access.log.2026-12-30", "offset": 1024, "log": "<접속 로그 한 줄>"}
```
이벤트 식별자는 `web` · `path` · `offset` · `log`로 만든다. `@timestamp`는 읽은 시각이라 넣지 않는다.

## 잃지 않게 한 것
- 브로커가 꺼져 있으면 시한 없이 다시 보낸다(`message.timeout.ms 0`). 횟수(`retries`)로 정하면 오래 꺼졌을 때 버린다.
- Fluent Bit은 Kafka의 확인을 받기 전에 오프셋 DB를 넘긴다. 그 사이 다시 뜨면 그 줄을 잃는다.
  그래서 DB를 컨테이너와 함께 비우고, 다시 뜨면 남아 있는 로그 파일을 처음부터 읽는다.
- 두 번 간 줄은 `path` · `offset` · `log`가 같아 식별자도 같다. Elasticsearch에는 한 건으로 남는다.
- 로그 파일이 지워지거나 EC2가 없어지면 보내지 못한 줄은 잃는다.

## 시험
```bash
bash collect/fluent-bit/test_offline.sh    # 고칠 때마다
bash collect/fluent-bit/test_web_log.sh    # 올리기 전에. nerdctl이면 RUNTIME=nerdctl
bash collect/fluent-bit/test_web_normalize.sh   # normalize.json을 고쳤을 때
LOAD=1 bash collect/fluent-bit/test_web_normalize.sh   # 브로커가 꺼졌다 켜져도 Elasticsearch에 1건인지
```
JDBC 드라이버는 Maven Central에서 받는다. 막힌 곳이면 `JDBC_JAR=<경로>`를 준다.
`LOAD=1`은 적재 흐름(G-05a)을 쓴다. `develop`에 들어오기 전에는 `LOAD_FLOW` · `ES_TEMPLATE`으로 파일을 준다.
