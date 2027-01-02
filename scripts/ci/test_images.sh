#!/usr/bin/env bash
# images.sh 시험 — aws와 docker를 가짜로 바꿔 돌린다. AWS와 도커에 닿지 않는다.
#   bash scripts/ci/test_images.sh [REF]
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
sh=$here/images.sh; ref=${1:-HEAD}; bad=0
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/bin"
cat > "$tmp/bin/aws" <<'FAKE'
#!/bin/sh
echo "aws $*" >> "$LOG"
case "$FAKE_ECR" in
  has) exit 0 ;;
  none) echo "An error occurred (ImageNotFoundException) when calling DescribeImages" >&2; exit 254 ;;
  denied) echo "An error occurred (AccessDeniedException) when calling DescribeImages" >&2; exit 254 ;;
esac
FAKE
cat > "$tmp/bin/docker" <<'FAKE'
#!/bin/sh
echo "docker $*" >> "$LOG"
[ "$1" = "${FAKE_DOCKER_FAIL:-}" ] && exit 1
for f in "$@"; do case "$f" in */Dockerfile) [ -f "$f" ] || { echo "Dockerfile 없음: $f" >&2; exit 1; } ;; esac; done
exit 0
FAKE
chmod +x "$tmp/bin/"*
export PATH="$tmp/bin:$PATH" LOG="$tmp/log" ECR=registry.example FAKE_ECR='' FAKE_DOCKER_FAIL='' NOW=''
open_day='2027-01-04 10:00 +0900'

check() { if [ "$2" = "$3" ]; then echo "PASS $1"; else echo "FAIL $1 — 기대 [$2] 실제 [$3]"; bad=1; fi; }
run_push() { : > "$LOG"; bash "$sh" push "$ref" > "$tmp/out" 2>&1; echo $?; }
count() { grep -c "^$1" "$LOG"; }

for t in 'open|2027-01-04 09:30 +0900' 'closed|2027-01-04 09:29 +0900' 'open|2027-01-04 17:19 +0900' \
  'closed|2027-01-04 17:20 +0900' 'closed|2027-01-02 11:00 +0900' 'open|2027-01-04 01:03 +0000' \
  'closed|2027-01-11 11:00 +0900' 'closed|2027-01-28 11:00 +0900' 'open|2027-02-02 11:00 +0900' 'closed|2027-02-03 11:00 +0900'; do
  check "시간 ${t#*|}" "${t%%|*}" "$(NOW="${t#*|}" bash "$sh" hours)"
done

n=$(bash "$sh" list "$ref" | wc -l)
check '태그 모양' "$n" "$(bash "$sh" list "$ref" | cut -f2 | grep -cE '^git-[0-9a-f]{7}$')"
check 'env 줄 수' "$n" "$(bash "$sh" env "$ref" | grep -cE '^TAG_[a-z_]+=git-')"
check '같은 커밋이면 바뀐 것 없음' '[]' "$(bash "$sh" changed "$ref" "$ref")"
bash "$sh" build no-such-image "$ref" > /dev/null 2>&1; check '없는 이름은 멈춤' 2 $?

if [ "$n" -gt 0 ]; then
  export NOW="$open_day"
  export FAKE_ECR=has;  check '모두 있으면 성공' 0 "$(run_push)"; check '  만들지 않음' 0 "$(count 'docker')"
  export FAKE_ECR=none; check '없으면 성공' 0 "$(run_push)"; check '  모두 올림' "$n" "$(count 'docker push')"
  export FAKE_ECR=denied; check '권한이 없으면 실패' 1 "$(run_push)"; check '  만들지 않음' 0 "$(count 'docker')"
  export FAKE_ECR=none FAKE_DOCKER_FAIL=build; check '빌드가 실패하면 실패' 1 "$(run_push)"; check '  올리지 않음' 0 "$(count 'docker push')"
  check '  나머지도 시도' "$n" "$(count 'docker build')"
  export FAKE_DOCKER_FAIL=push; check '올리기가 실패하면 실패' 1 "$(run_push)"
  export FAKE_DOCKER_FAIL='' NOW='2027-01-04 17:25 +0900'; run_push > /dev/null; check '시간이 지나면 올리지 않음' 0 "$(count 'docker push')"
fi
[ "$bad" = 0 ] && echo "모두 통과"
exit "$bad"
