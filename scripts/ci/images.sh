#!/usr/bin/env bash
# 서비스 이미지를 찾고 · 만들고 · ECR에 올린다(G-11a). 내 PC와 GitHub Actions가 같은 파일을 쓴다.
# backend · frontend · ml 저장소에 같은 파일이 있다. 한 곳을 고치면 세 곳 모두 고친다.
#
#   bash scripts/ci/images.sh list [REF]             무엇을 어떤 태그로 만드나 (이름 · 태그 · 빌드 폴더 · Dockerfile)
#   bash scripts/ci/images.sh env [REF]              TAG_이름=태그 — infra의 images.env와 같은 꼴
#   bash scripts/ci/images.sh changed BASE [REF]     BASE와 견줘 다시 만들어야 하는 것(JSON 배열)
#   bash scripts/ci/images.sh build 이름 [REF]       만들기만 한다. 아직 합치지 않은 브랜치도 된다(예: origin/feature/…)
#   bash scripts/ci/images.sh hours                  지금 AWS에 올려도 되는 시간인가(open · closed)
#   bash scripts/ci/images.sh push [REF]             ECR에 없는 것만 만들어 올린다(GitHub Actions가 main에서만 부른다)
#
# 서비스 이름을 적어 두지 않는다. Dockerfile이 있으면 대상이 된다.
#   services/<이름>/Dockerfile → <이름> · spark/docker/Dockerfile → detect-job(탐지 코드가 있을 때만)
#   web/Dockerfile → web · 맨 위 Dockerfile → ml
# 태그는 git-<짧은 sha>다(ADR-161). sha는 그 이미지에 들어가는 파일을 마지막으로 바꾼 커밋이다.
#   그래서 바뀌지 않은 서비스는 태그가 그대로고, 한 번 못 올린 이미지는 다음 실행이 알아서 채운다.
# 빌드에는 git에 있는 파일만 들어간다(git archive). 커밋하지 않은 수정과 비밀 파일은 들어가지 않는다.
set -euo pipefail
export MSYS_NO_PATHCONV=1
cd "$(git -C "$(dirname "$0")" rev-parse --show-toplevel)"

SPARK_DOCKER=spark/docker
GRADLE_SHARED="gradlew settings.gradle build.gradle gradle"

die() { echo "[중단] $*" >&2; exit 2; }
has() { [ -n "$(git ls-tree -r --name-only "$1" -- "$2")" ]; }

# 이름|빌드 폴더|Dockerfile|이미지에 들어가는 경로들
find_images() {
  local ref=$1 f name
  git ls-tree -r --name-only "$ref" -- services | { grep -E '^services/[^/]+/Dockerfile$' || true; } | while read -r f; do
    name=${f#services/}; name=${name%/Dockerfile}
    echo "$name|.|$f|services/$name $GRADLE_SHARED"
  done
  # 패키징 파일(spark/docker)이 아직 없는 브랜치는 지금 폴더의 것을 쓴다 — 합치기 전에 시험하려고
  if { has "$ref" "$SPARK_DOCKER/Dockerfile" || [ -f "$SPARK_DOCKER/Dockerfile" ]; } \
    && [[ "$(git ls-tree -r --name-only "$ref" -- spark/detect-job/src/main)" == *.scala* ]]; then
    echo "detect-job|spark|$SPARK_DOCKER/Dockerfile|spark/detect-job spark/build.sbt spark/project $SPARK_DOCKER"
  fi
  if has "$ref" web/Dockerfile; then echo "web|web|web/Dockerfile|web"; fi
  if has "$ref" Dockerfile; then echo "ml|.|Dockerfile|Dockerfile .dockerignore pyproject.toml src"; fi
}

tag_of() {   # REF 경로… → git-abc1234
  local ref=$1 sha; shift
  sha=$(git log -1 --format=%H "$ref" -- "$@")
  [ -n "$sha" ] || die "이력에서 $* 를 찾지 못했다"
  echo "git-${sha:0:7}"
}

need_history() {
  [ "$(git rev-parse --is-shallow-repository)" = false ] || die "이력이 잘린 저장소다 — 전체 이력으로 받는다(checkout의 fetch-depth: 0)"
}

list() {
  local ref=$1 name ctx file paths
  need_history
  find_images "$ref" | while IFS='|' read -r name ctx file paths; do
    # shellcheck disable=SC2086
    printf '%s\t%s\t%s\t%s\n' "$name" "$(tag_of "$ref" $paths)" "$ctx" "$file"
  done
}

build() {   # 이름 REF 이미지주소
  local want=$1 ref=$2 image=$3 row ctx file dir rc=0
  row=$(find_images "$ref" | grep "^$want|" || true)
  [ -n "$row" ] || die "$ref 에 $want 이미지가 없다. 있는 것: $(find_images "$ref" | cut -d'|' -f1 | paste -sd' ' -)"
  IFS='|' read -r _ ctx file _ <<<"$row"
  dir=$(mktemp -d)
  git archive "$ref" | tar -x -C "$dir"
  if [ "$want" = detect-job ] && [ ! -f "$dir/$file" ]; then cp -R "$SPARK_DOCKER" "$dir/spark/"; fi
  # 노드가 x86_64다(infra terraform/daily). Mac에서 만들어도 같은 이미지가 나오게 한다
  docker build --platform linux/amd64 -f "$dir/$file" -t "$image" \
    --label "org.opencontainers.image.revision=$(git rev-parse "$ref")" "$dir/$ctx" || rc=$?
  rm -rf "$dir"
  return "$rc"
}

# 공용 AWS는 운영 시간에만 쓴다(PRD C-8 · ADR-183). 17:20에 백업하고 내리므로 그 뒤에는 새로 올리지 않는다.
# 올리지 않는 날은 기본 설계서 [실행 환경]의 휴강일과 채용특강일(1/28)이고, 2027-02-02가 마지막 날이다. NOW는 시험용이다.
CLOSED_DATES="2026-12-31 2027-01-01 2027-01-11 2027-01-25 2027-01-28"
LAST_DATE=2027-02-02
hours() {
  local d dow hm
  read -r d dow hm < <(TZ=Asia/Seoul date -d "${NOW:-now}" '+%F %u %H%M')
  if [ "$dow" -le 5 ] && [ "$hm" -ge 0930 ] && [ "$hm" -lt 1720 ] && [[ " $CLOSED_DATES " != *" $d "* ]] \
    && [[ ! "$d" > "$LAST_DATE" ]]; then echo open; else echo closed; fi
}

# 있음 · 없음 · 모름(권한 · 통신 문제)을 가른다. 모름을 "없음"으로 보면 엉뚱한 원인으로 멈춘다
in_ecr() {
  local err
  if err=$(aws ecr describe-images --repository-name "zerolog/$1" --image-ids "imageTag=$2" 2>&1 >/dev/null); then return 0; fi
  [[ "$err" == *ImageNotFoundException* ]] && return 1
  echo "$err" >&2
  return 2
}

push() {
  local ref=$1 rows name tag rc bad=0 image
  [ -n "${ECR:-}" ] || die "ECR=<레지스트리 주소>를 준다"
  rows=$(list "$ref")
  [ -n "$rows" ] || { echo "만들 이미지가 없다"; return 0; }
  while IFS=$'\t' read -r name tag _ _; do
    rc=0; in_ecr "$name" "$tag" || rc=$?
    if [ "$rc" = 0 ]; then echo "[그대로] $name $tag — 이미 있다"; continue; fi
    if [ "$rc" != 1 ]; then echo "[실패] $name — ECR을 읽지 못했다"; bad=1; continue; fi
    image="$ECR/zerolog/$name:$tag"
    if ! build "$name" "$ref" "$image" </dev/null; then echo "[실패] $name — 빌드"; bad=1; continue; fi
    # 빌드하는 사이에 시간이 지났을 수 있다
    if [ "$(hours)" != open ]; then echo "[멈춤] 운영 시간이 끝났다 — 남은 것은 다음 실행이 올린다"; break; fi
    if docker push "$image" </dev/null; then echo "[올림] $name $tag"; else echo "[실패] $name — 올리기"; bad=1; fi
  done <<<"$rows"
  return "$bad"
}

cmd=${1:-}; shift || true
case "$cmd" in
  list) list "${1:-HEAD}" ;;
  env) list "${1:-HEAD}" | while IFS=$'\t' read -r n t _ _; do echo "TAG_${n//-/_}=$t"; done ;;
  changed)
    [ $# -ge 1 ] || die "BASE를 준다"
    base=$1; ref=${2:-HEAD}; names=()
    while IFS='|' read -r n _ _ p; do
      # BASE를 모르면(첫 push) 모두 만든다
      # shellcheck disable=SC2086
      if git cat-file -e "$base^{commit}" 2>/dev/null && git diff --quiet "$base" "$ref" -- $p; then continue; fi
      names+=("\"$n\"")
    done < <(find_images "$ref")
    (IFS=,; echo "[${names[*]-}]") ;;
  build)
    [ $# -ge 1 ] || die "이름을 준다. 있는 것: $(find_images HEAD | cut -d'|' -f1 | paste -sd' ' -)"
    build "$1" "${2:-HEAD}" "zerolog/$1:local"
    echo "만들었다: zerolog/$1:local (${2:-HEAD})" ;;
  hours) hours ;;
  push) push "${1:-HEAD}" ;;
  *) sed -n '2,12p' "$0"; exit 2 ;;
esac
