#!/usr/bin/env bash
# 설정이 G-24 명세대로인지, 설치 스크립트가 실패를 잡아내는지 본다. 가짜 docker로 돌려 Docker · Kafka · AWS가 없어도 된다.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
T="$(mktemp -d)"
export T
trap 'rm -rf "${T:?}"' EXIT
BAD=0

echo "--- 설정"
python3 - "$HERE" <<'PY' || BAD=1
import re
import sys
from pathlib import Path

here, bad = Path(sys.argv[1]), 0


def check(name, ok):
    global bad
    print("PASS" if ok else "FAIL", name)
    bad |= not ok


sections, cur = [], None
for line in (here / "fluent-bit.conf").read_text(encoding="utf-8").splitlines():
    line = line.strip()
    if not line or line.startswith("#"):
        continue
    if line.startswith("["):
        cur = {"_": line.strip("[]")}
        sections.append(cur)
    else:
        k, v = line.split(None, 1)
        cur[k.lower()] = v
ins = [s for s in sections if s["_"] == "INPUT"]
outs = [s for s in sections if s["_"] == "OUTPUT"]
svc = next(s for s in sections if s["_"] == "SERVICE")
i, o = ins[0], outs[0]

check("입력 하나 · 출력 하나", len(ins) == 1 and len(outs) == 1)
check("Juice Shop 접속 로그만 읽는다", i["name"] == "tail" and i["path"] == "/var/log/juice-shop/access.log.*")
check("식별자 재료: path · offset을 붙인다", i.get("path_key") == "path" and i.get("offset_key") == "offset")
check("로그 줄을 바꾸지 않는다(parser · filter · multiline 없음)",
      not {"parser", "multiline", "multiline.parser", "key"} & set(i) and all(s["_"] != "FILTER" for s in sections))
check("디스크 버퍼", i.get("storage.type") == "filesystem" and svc.get("storage.path", "").startswith("/var/lib/fluent-bit/"))
check("다시 뜨면 처음부터 읽는다", i.get("read_from_head", "").lower() == "on" and i.get("db", "").startswith("/run/fluent-bit/"))
check("토픽 logs.raw.juice · json", o["name"] == "kafka" and o["topics"] == "logs.raw.juice" and o["format"] == "json")
check("메시지 키 · 헤더 · http 전용 설정이 없다",
      not [k for k in o if k.startswith(("message_key", "json_date", "header", "raw_log_key"))])
check("timestamp_key를 바꾸지 않는다(기본 @timestamp)", "timestamp_key" not in o)
check("TLS와 고정한 인증서", o.get("rdkafka.security.protocol") == "SSL" and o.get("rdkafka.ssl.ca.location") == "/etc/fluent-bit/ca.pem"
      and "rdkafka.enable.ssl.certificate.verification" not in o)
check("확인(acks=all)을 기다린다", o.get("rdkafka.request.required.acks", o.get("rdkafka.acks")) == "all")
check("버리는 시한 · 횟수가 없다", o.get("retry_limit") == "no_limits" and o.get("rdkafka.message.timeout.ms") == "0"
      and not {"rdkafka.retries", "rdkafka.message.send.max.retries", "rdkafka.delivery.timeout.ms"} & set(o))
check("주소를 적어 두지 않는다", o["brokers"] == "${KAFKA_BROKERS}")

c = "\n".join(x for x in (here / "docker-compose.yml").read_text(encoding="utf-8").splitlines() if not x.strip().startswith("#"))
check("Fluent Bit 5.2.1", re.search(r"image: fluent/fluent-bit:5\.2\.1$", c, re.M) is not None)
check("호스트와 같은 경로를 읽기 전용으로", "- /var/log/juice-shop:/var/log/juice-shop:ro" in c)
check("오프셋 DB 자리는 다시 뜨면 비고, 버퍼는 남는다", re.search(r"tmpfs:\n\s+- /run/fluent-bit$", c, re.M) is not None
      and "- buffer:/var/lib/fluent-bit" in c)
check("인증서 · 설정은 읽기 전용", "./ca.pem:/etc/fluent-bit/ca.pem:ro" in c and "fluent-bit.conf:/etc/fluent-bit/fluent-bit.conf:ro" in c)
check("다시 뜬다 · 권한 상승 금지", "restart: unless-stopped" in c and "no-new-privileges:true" in c and "privileged: true" not in c)
sys.exit(bad)
PY

echo "--- 설치"
mkdir "$T/bin" "$T/logs"
cat > "$T/bin/id" <<'C'
#!/usr/bin/env bash
[ "${BREAK:-}" = not_root ] && echo 1000 || echo 0
C
cat > "$T/bin/docker" <<'C'
#!/usr/bin/env bash
b="${BREAK:-}"
echo "$*" >> "$T/calls"
case "$1" in
  compose) [ "$b" != compose ] ;;
  inspect) case "$b" in stopped) echo "false 0" ;; looping) echo "true 3" ;; *) echo "true 0" ;; esac ;;
  logs)
    case "$b" in
      wrong_ca) echo "ssl://x:5140/bootstrap: SSL handshake failed: certificate verify failed" ;;
      refused) echo "ssl://x:5140/bootstrap: Connect to ipv4#192.0.2.1:5140 failed: Connection refused" ;;
      no_dns) echo "ssl://x:5140/bootstrap: Failed to resolve 'x:5140'" ;;
      *) echo "[output:kafka:kafka.0] brokers='x:5140' topics='logs.raw.juice'" ;;
    esac ;;
esac
C
chmod +x "$T/bin/"*
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=t -keyout "$T/k" -out "$T/ca" 2>/dev/null
echo nope > "$T/not-a-cert"
export PATH="$T/bin:$PATH" APP="$T/app" LOGS="$T/logs" WAIT=0
ok() { echo "PASS $*"; }
ng() { echo "FAIL $*"; BAD=1; }
run() { bash "$HERE/install.sh" "$@" > "$T/out" 2>&1; }

if run nlb.example "$T/ca"; then ok "정상이면 설치"; else ng "정상인데 실패"; cat "$T/out"; fi
[ "$(cat "$APP/.env")" = "KAFKA_BROKERS=nlb.example:5140,nlb.example:5141,nlb.example:5142" ] && ok "브로커 셋의 포트 5140 ~ 5142" || ng "브로커 주소가 다르다"
if cmp -s "$T/ca" "$APP/ca.pem" && cmp -s "$HERE/fluent-bit.conf" "$APP/fluent-bit.conf" && cmp -s "$HERE/docker-compose.yml" "$APP/docker-compose.yml"; then
  ok "설정 · 인증서를 그대로 둔다"
else ng "둔 파일이 다르다"; fi
if run nlb2.example "$T/ca" && grep -q 'nlb2.example:5140' "$APP/.env" && ! grep -q 'nlb.example' "$APP/.env"; then ok "다음 날 새 주소로 다시 설치"; else ng "다시 설치하면 옛 주소가 남는다"; fi
for b in not_root compose stopped looping wrong_ca refused no_dns; do
  if BREAK="$b" run x "$T/ca"; then ng "잡지 못함: $b"; else ok "잡아냄: $b"; fi
done
if run x; then ng "잡지 못함: 인증서를 안 줌"; else ok "잡아냄: 인증서를 안 줌"; fi
if run x "$T/not-a-cert"; then ng "잡지 못함: 인증서가 아닌 파일"; else ok "잡아냄: 인증서가 아닌 파일"; fi
: > "$T/calls"
if LOGS="$T/none" run x "$T/ca" || [ -s "$T/calls" ]; then ng "로그 폴더가 없는데 시작했다"; else ok "로그 폴더가 없으면 시작하지 않는다"; fi

echo
[ "$BAD" = 0 ] && echo "모두 통과" || echo "실패한 항목이 있다"
exit "$BAD"
