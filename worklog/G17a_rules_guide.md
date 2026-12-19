# G-17a AWS WAF 웹 공격 탐지 규칙 해설서 (`R-006 ~ R-024`, `R-010` 제외)

이 문서는 `data/postgres-init/rules/g17a/`에 등록된 **18개 AWS WAF 단일 이벤트 탐지 규칙** 각각에 대해 아래 네 가지를 정리한 참고 문서다.

1. **어떤 공격을 탐지해야 하는지**
2. **탐지 규칙의 연산자 표기**
3. **정규식(조건) 조각별 한국어 해석과 예시**
4. **왜 그 필드와 연산자로 그렇게 탐지하는지**

---

## 공통 전제 · 연산자 · 정규식 기호 사전

- **공통 전제**: 모든 18개 규칙은 `source_type = 'aws_waf'`, `engine = 'simple'`, `group_by = 'src_ip'`, `on_missing = 'skip'`으로 동작한다.
- **AWS WAF 관리형 라벨(`rule_labels`) 미사용 / `action = 'allow'` 제한 미적용**: WAF 라벨에 의존하지 않고 정규화된 요청 필드를 직접 검사한다.
- **`http_headers` 정규화 형식**: `소문자이름: 값\n소문자이름: 값` 형태의 줄바꿈 문자열(`G-13_CollectWaf.md`).
- **연산자 표기**:
  - `=` : 값 전체가 정확히 일치 (`equal`)
  - `IN` / `NOT IN` : 값 전체가 목록에 포함 / 미포함 (`in` / `not_in`)
  - `REGEX` : 문자열 안에 정규식 패턴이 부분 포함 (`regex`, `find()`)
  - `NOT REGEX` : 문자열 안에 정규식 패턴이 없음 (`not_regex`, 값이 존재할 때만 반전하며 `null`이면 `skip`)
  - `AND` (`all`) : 모든 조건을 동시에 만족해야 탐지
  - `OR` (`any`) : 여러 조건 중 하나라도 만족하면 탐지

### 정규식 기호 미니 사전
| 기호 | 뜻 |
|---|---|
| `(?i)` | 대소문자 무시 (`UNION` = `union`) |
| `(?m)` / `(?im)` | 멀티라인 모드 (`^`와 `$`가 전체 문자열이 아니라 **각 줄의 시작·끝**에 매칭) |
| `\|` | `OR` (왼쪽 또는 오른쪽 패턴 중 하나라도 맞으면 일치) |
| `\s` / `\S` | 공백 문자 1개 / 공백이 아닌 문자 1개 |
| `\d` / `\w` | 숫자(`0-9`) 1개 / 영문·숫자·`_` 1개 |
| `.` | 아무 문자나 1개 (`.+`는 1글자 이상, `.*`는 0글자 이상) |
| `*` / `+` / `?` | 앞 항목이 **0개 이상** / **1개 이상** / **있어도 되고 없어도 됨(선택)** |
| `{0,40}` | 앞 항목이 **0회~40회** 반복 |
| `^` / `$` | 줄(또는 문자열)의 **시작** / **끝** |
| `\b` | 단어 경계 (예: `id\b`는 `id`는 잡지만 `idea`는 안 잡음) |
| `\(`, `\.`, `\$`, `\\` | 특수문자 `(`, `.`, `$`, `\` 그 자체를 문자 그대로 찾음 |
| `[abc]` / `[^abc]` | `a`·`b`·`c` 중 1글자 / `a`·`b`·`c`를 **제외한** 1글자 |

*(참고: 아래 패턴 표기에서는 읽기 편하도록 `|` 양옆에 공백을 넣었지만, 실제 `.sql` 파일에는 공백 없이 붙어 있다.)*

---

## 규칙별 상세 해설 (18개)

### R-006 · SQL Injection (`P2`)
- **파일**: `data/postgres-init/rules/g17a/R-006_sqli.sql`
- **1. 탐지해야 하는 공격**: 웹 요청에 SQL 구문을 끼워 넣어 DB 조회 조건을 조작하거나 데이터를 탈취하는 공격.
- **2. 연산자 표기**:
  ```text
  (url_path     REGEX SQLi패턴)
  OR (url_query    REGEX SQLi패턴)
  OR (http_headers REGEX SQLi패턴)
  ```
- **3. `SQLi패턴` 조각별 해석** (`(?i)` 대소문자 무시):
  | # | 정규식 조각 | 한국어 해석 | 잡히는 예시 |
  |---|---|---|---|
  | 1 | `union(\s\|%20\|%2b\|\+)+(all(\s\|%20\|%2b\|\+)+)?select` | `UNION SELECT` 또는 `UNION ALL SELECT` (사이 공백·`+`·`%20` 허용) | `UNION SELECT`, `union+all+select` |
  | 2 | `select(\s\|%20)+.+(\s\|%20)+from` | `SELECT (컬럼) FROM` 조회 구문 | `SELECT * FROM users` |
  | 3 | `sleep\s*\(` | `SLEEP(` 함수 (시간 지연 Blind SQLi) | `SLEEP(5)`, `sleep (15)` |
  | 4 | `benchmark\s*\(` | `BENCHMARK(` 함수 (MySQL 시간 지연 SQLi) | `BENCHMARK(100000,MD5(1))` |
  | 5 | `waitfor(\s\|%20)+delay` | `WAITFOR DELAY` 구문 (MSSQL 시간 지연 SQLi) | `WAITFOR DELAY '0:0:5'` |
  | 6 | `('\|%27)(\s\|%20)*(or\|and)(\s\|%20)*['"0-9]+\s*=\s*['"0-9]+` | 작은따옴표(`'`/`%27`) 뒤 `OR`/`AND` + `1=1` 같은 비교식 | `' OR 1=1`, `%27or%201=1` |
  | 7 | `information_schema` | DB 테이블·컬럼 구조를 캐내는 메타데이터 이름 | `FROM information_schema.tables` |
- **4. 왜 이렇게 탐지하는가**:
  - 공격이 경로·쿼리·헤더 중 어디든 들어올 수 있어 3개 필드를 `OR`로 묶는다.
  - `select`·`or` 같은 단일 단어는 일반 검색어 오탐이 크므로 `UNION SELECT`, `' OR 1=1`처럼 SQL 문법 조합을 `REGEX`로 매칭한다.

---

### R-007 · XSS (`P2`)
- **파일**: `data/postgres-init/rules/g17a/R-007_xss.sql`
- **1. 탐지해야 하는 공격**: 악성 JavaScript를 요청에 삽입해 피해자 브라우저에서 실행시켜 쿠키 탈취·세션 하이재킹을 노리는 공격.
- **2. 연산자 표기**:
  ```text
  (url_path     REGEX XSS패턴)
  OR (url_query    REGEX XSS패턴)
  OR (http_headers REGEX XSS패턴)
  ```
- **3. `XSS패턴` 조각별 해석** (`(?i)` 대소문자 무시):
  | # | 정규식 조각 | 한국어 해석 | 잡히는 예시 |
  |---|---|---|---|
  | 1 | `<\s*script` / `%3c\s*script` | `<script` 시작 태그 (공백·URL 인코딩 `%3c` 포함) | `<script>`, `%3cscript` |
  | 2 | `</\s*script\s*>` | `</script>` 닫는 태그 | `</script>` |
  | 3 | `javascript\s*:` | `javascript:` 스킴 실행 시도 | `javascript:alert(1)` |
  | 4 | `on(error\|load\|mouseover\|focus\|click)\s*=` | HTML 이벤트 핸들러 속성 주입 | `onerror=alert(1)`, `onload=...` |
  | 5 | `alert(\?\.)?\s*(\(\|%28)` | `alert(` 호출 (옵셔널 체이닝 `?.` 및 `%28` 인코딩 포함) | `alert(1)`, `alert?.(1)` |
  | 6 | `document(\?\.)?\.cookie` | 브라우저 쿠키 접근 구문 (`?.` 우회 포함) | `document.cookie`, `document?.cookie` |
- **4. 왜 이렇게 탐지하는가**:
  - XSS 페이로드는 URI·쿼리·`Referer` 등 헤더로 모두 들어올 수 있어 3개 필드를 `OR`로 검사한다.
  - 인코딩(`%3c`, `%28`)과 GoTestWAF 변형(`alert?.(document?.cookie)`)을 한 번에 잡기 위해 `REGEX`를 사용한다.

---

### R-008 · Path Traversal · LFI (`P2`)
- **파일**: `data/postgres-init/rules/g17a/R-008_path_traversal_lfi.sql`
- **1. 탐지해야 하는 공격**: 상위 디렉토리 이동(`../`)으로 웹 루트 밖의 시스템 민감 파일을 열람하려는 공격.
- **2. 연산자 표기**:
  ```text
  (url_path  REGEX LFI패턴)
  OR (url_query REGEX LFI패턴)
  ```
- **3. `LFI패턴` 조각별 해석** (`(?i)` 대소문자 무시):
  | # | 정규식 조각 | 한국어 해석 | 잡히는 예시 |
  |---|---|---|---|
  | 1 | `(\.\.\|%2e%2e)(/\|\\\|%2f\|%5c)` | `..` 또는 `%2e%2e` 뒤에 슬래시(`/`, `\`, `%2f`, `%5c`)가 오는 상위 폴더 이동 | `../../etc/passwd`, `%2e%2e%2f` |
  | 2 | `/etc/(passwd\|shadow)` | 리눅스 계정·비밀번호 해시 파일 경로 | `/etc/passwd`, `/etc/shadow` |
  | 3 | `boot\.ini` / `win\.ini` | 윈도우 시스템 설정 파일명 | `c:\windows\win.ini` |
  | 4 | `/proc/self/` | 현재 프로세스 환경변수·메모리 노출 경로 | `/proc/self/environ` |
- **4. 왜 이렇게 탐지하는가**:
  - 경로 이동은 URL 경로 자체나 파일 파라미터(`?file=`)로 들어오므로 `url_path`·`url_query`를 `OR`로 본다.
  - 슬래시 종류(`/`, `\`)와 URL 인코딩 변형(`%2e%2e%2f`)을 함께 잡기 위해 `REGEX`를 쓴다.

---

### R-009 · RFI (`P1`)
- **파일**: `data/postgres-init/rules/g17a/R-009_rfi.sql`
- **1. 탐지해야 하는 공격**: 서버가 외부 공격자 URL의 원격 스크립트나 PHP 스트림을 코드로 불러와 실행(RCE)하게 만드는 공격.
- **2. 연산자 표기**:
  ```text
  url_query REGEX RFI패턴
  ```
- **3. `RFI패턴` 조각별 해석** (`(?i)` 대소문자 무시):
  | # | 정규식 조각 | 한국어 해석 | 잡히는 예시 |
  |---|---|---|---|
  | 1 | `(^\|&)(file\|page\|include\|path\|load\|template\|src\|doc)=(https?\|ftp\|php\|data)(:\|%3a)(//\|%2f%2f)` | 쿼리 시작(`^`)이나 `&` 뒤의 파일/템플릿 파라미터 값으로 외부 URL 스킴(`http://`, `https://`, `ftp://`, `php://`, `data://`)을 전달 | `template=http://evil.com/shell.txt` |
  | 2 | `php://(input\|filter)` | PHP 스트림 래퍼를 통한 코드 실행·소스 유출 시도 | `file=php://filter/convert.base64-encode/...` |
  | 3 | `data://text/` | Data URI 스킴으로 인라인 스크립트 주입 | `page=data://text/plain;base64,...` |
- **4. 왜 이렇게 탐지하는가**:
  - 단순 `http://`만 잡으면 정상 리다이렉트·콜백 파라미터와 겹쳐 오탐이 크므로, **파일 포함 성격의 키 + 외부 스킴 조합**만 `url_query`에서 정밀 매칭한다.

---

### R-011 · OS Command Injection (`P1`)
- **파일**: `data/postgres-init/rules/g17a/R-011_os_cmd_injection.sql`
- **1. 탐지해야 하는 공격**: 서버의 시스템 쉘 호출에 명령 구분자를 끼워 넣어 임의 OS 명령을 실행하려는 공격.
- **2. 연산자 표기**:
  ```text
  (url_path     REGEX CMD패턴)
  OR (url_query    REGEX CMD패턴)
  OR (http_headers REGEX CMD패턴)
  ```
- **3. `CMD패턴` 조각별 해석** (`(?i)` 대소문자 무시):
  | # | 정규식 조각 | 한국어 해석 | 잡히는 예시 |
  |---|---|---|---|
  | 1 | `(;\|\|\|&&\|`\|%3b\|%7c\|%60)(\s\|%20)*(cat\|id\|whoami\|uname\|wget\|curl\|sh\|bash\|nc\|python\|perl)\b` | 쉘 구분자(`;`, `\|`, `&&`, `` ` `` 및 인코딩) 뒤에 공백(0개 이상) + OS 명령어(단어 경계 `\b`) | `;cat /etc/hosts`, `\|id`, `%60curl` |
  | 2 | `\$\([^)]+\)` | 쉘 명령 치환 문법 `$(명령어)` | `$(whoami)`, `$(id)` |
  | 3 | `--exec=(`\|%60)?` | git 등 CLI 도구의 명령 실행 옵션 주입 | `--exec=\`id\``, `--exec=%60id%60` |
- **4. 왜 이렇게 탐지하는가**:
  - `id`·`cat`만 찾으면 `product_id`, `category` 같은 정상 단어에 오탐이 터지므로, **쉘 구분자 바로 뒤에 독립 단어(`\b`)로 명령어가 올 때만** `REGEX`로 탐지한다.

---

### R-012 · Log4j RCE (`P1`)
- **파일**: `data/postgres-init/rules/g17a/R-012_log4j_rce.sql`
- **1. 탐지해야 하는 공격**: Log4j JNDI Lookup 구문(`${jndi:ldap://...}`)을 주입해 원격 코드를 실행시키는 공격(Log4Shell).
- **2. 연산자 표기**:
  ```text
  (url_path     REGEX Log4j패턴)
  OR (url_query    REGEX Log4j패턴)
  OR (http_headers REGEX Log4j패턴)
  ```
- **3. `Log4j패턴` 조각별 해석** (`(?i)` 대소문자 무시):
  | # | 정규식 조각 | 한국어 해석 | 잡히는 예시 |
  |---|---|---|---|
  | 1 | `\$\{(jndi\|lower\|upper\|env\|sys\|ctx)\s*:` | `${` 뒤에 Log4j Lookup 키워드 + `:` | `${jndi:ldap://evil/a}`, `${lower:j}ndi` |
  | 2 | `%24%7b(jndi\|lower\|upper\|env\|sys\|ctx)%3a` | `${...:`의 URL 인코딩 변형 (`$`=`%24`, `{`=`%7b`, `:`=`%3a`) | `%24%7bjndi%3aldap://...` |
- **4. 왜 이렇게 탐지하는가**:
  - Log4j 공격은 서버가 로깅하는 모든 위치(`X-Api-Version`, `User-Agent` 헤더, URI, 쿼리)로 들어오므로 3개 필드를 `OR`로 검사하며, `${lower:}` 같은 난독화 우회까지 `REGEX`로 포착한다.

---

### R-013 · LDAP Injection (`P2`)
- **파일**: `data/postgres-init/rules/g17a/R-013_ldap_injection.sql`
- **1. 탐지해야 하는 공격**: LDAP 검색 필터에 논리 연산 구문을 끼워 넣어 인증을 우회하거나 전체 계정을 조회하는 공격.
- **2. 연산자 표기**:
  ```text
  (url_query    REGEX LDAP패턴)
  OR (http_headers REGEX LDAP패턴)
  ```
- **3. `LDAP패턴` 조각별 해석** (`(?i)` 대소문자 무시):
  | # | 정규식 조각 | 한국어 해석 | 잡히는 예시 |
  |---|---|---|---|
  | 1 | `\)\s*\([\|&!]\s*\(` | 기존 필터 닫기 `)` 후 논리식 `(\|(` · `(&(` · `(!(` 열기 | `admin)(\|(uid=*))` |
  | 2 | `\(\*\)\s*\(` | 와일드카드 필터 `(*)(` 결합 | `(*)(uid=*)` |
  | 3 | `%29\s*%28(%7c\|%26\|%21)%28` | `)(\|(` · `(&(` · `(!(`의 URL 인코딩 변형 | `%29%28%7c%28` |
  | 4 | `\)\(\w+=\*\)` | `)` 뒤 `(속성명=*)` 조건 추가 | `)(uid=*)` |
- **4. 왜 이렇게 탐지하는가**:
  - 일반 괄호 하나만 보면 정상 텍스트와 구분되지 않으므로, LDAP 필터 특유의 연속 괄호+연산자 구조를 `REGEX`로 잡는다.

---

### R-014 · SSTI (`P1`)
- **파일**: `data/postgres-init/rules/g17a/R-014_ssti.sql`
- **1. 탐지해야 하는 공격**: 서버 템플릿 엔진(Jinja2·Twig·Freemarker·EL) 표현식을 주입해 서버 코드를 실행하려는 공격.
- **2. 연산자 표기**:
  ```text
  (url_path     REGEX SSTI패턴)
  OR (url_query    REGEX SSTI패턴)
  OR (http_headers REGEX SSTI패턴)
  ```
- **3. `SSTI패턴` 조각별 해석** (`(?i)` 대소문자 무시):
  | # | 정규식 조각 | 한국어 해석 | 잡히는 예시 |
  |---|---|---|---|
  | 1 | `\{\{[^}]{0,120}(__class__\|__mro__\|__subclasses__\|config\|self\|\d+\s*\*\s*\d+)[^}]{0,120}\}\}` | `{{ ... }}` 안에 파이썬 내부 속성(`__class__` 등) 또는 곱셈 테스트(`7*7`)가 포함됨 (`{0,120}`으로 길이 제한) | `{{7*7}}`, `{{''.__class__.__mro__}}` |
  | 2 | `\$\{\s*\d+\s*\*\s*\d+\s*\}` | EL 템플릿 수식 테스트 `${숫자*숫자}` | `${7*7}` |
  | 3 | `<#assign\b` | Freemarker 템플릿 변수 할당·객체 실행 지시문 | `<#assign ex="freemarker.template.utility.Execute"?new()>` |
- **4. 왜 이렇게 탐지하는가**:
  - 단순 `{{`만 찾으면 일반 데이터와 오탐이 나므로, 중괄호 안에 실제 템플릿 실행 키워드나 수식이 들어있는 경우만 `REGEX`로 매칭하고 길이 상한(`{0,120}`)으로 ReDoS를 방지한다.

---

### R-015 · CRLF Injection (`P2`)
- **파일**: `data/postgres-init/rules/g17a/R-015_crlf_injection.sql`
- **1. 탐지해야 하는 공격**: 개행 문자 인코딩을 주입해 HTTP 응답 헤더(`Set-Cookie`, `Location`)를 위조하거나 응답 분할을 일으키는 공격.
- **2. 연산자 표기**:
  ```text
  (url_path  REGEX CRLF패턴)
  OR (url_query REGEX CRLF패턴)
  ```
- **3. `CRLF패턴` 조각별 해석** (`(?i)` 대소문자 무시):
  | # | 정규식 조각 | 한국어 해석 | 잡히는 예시 |
  |---|---|---|---|
  | 1 | `(%0d%0a\|%0d\|%0a\|%e5%98%8d\|%e5%98%8a)` | ASCII 개행 인코딩(`%0d%0a`, `%0d`, `%0a`) 또는 유니코드 개행 우회(`%e5%98%8d`, `%e5%98%8a`) | `%0d%0a`, `%e5%98%8d` |
  | 2 | `.{0,40}(set-cookie\|location\|content-length\|http/\|x-forwarded-)` | 개행 인코딩 뒤 40자 이내에 위조할 HTTP 헤더/응답 키워드가 뒤따름 | `%e5%98%8dSet-cookie%3acrlf%3dinjection` |
- **4. 왜 이렇게 탐지하는가**:
  - 단순 줄바꿈(`%0a`)만 잡으면 정상 멀티라인 텍스트에 오탐이 생기므로, 개행 직후 HTTP 응답 헤더 이름이 결합된 패턴만 `REGEX`로 잡는다.

---

### R-016 · SSI Injection (`P1`)
- **파일**: `data/postgres-init/rules/g17a/R-016_ssi_injection.sql`
- **1. 탐지해야 하는 공격**: HTML 주석 모양의 서버 지시문(`<!--#exec ...-->`)을 삽입해 서버 명령이나 파일을 실행시키는 공격.
- **2. 연산자 표기**:
  ```text
  (url_path  REGEX SSI패턴)
  OR (url_query REGEX SSI패턴)
  ```
- **3. `SSI패턴` 조각별 해석** (`(?i)` 대소문자 무시):
  | # | 정규식 조각 | 한국어 해석 | 잡히는 예시 |
  |---|---|---|---|
  | 1 | `(<!--\|%3c!--)\s*#(exec\|include\|echo\|config\|flastmod\|fsize)\b` | HTML 주석 시작(`<!--` 또는 `%3c!--`) 뒤 공백(0개 이상) + `#` + SSI 지시어(단어 경계 `\b`) | `<!--#exec cmd="whoami"-->`, `%3c!--#include virtual="..."` |
- **4. 왜 이렇게 탐지하는가**:
  - 일반 HTML 주석(`<!-- note -->`)은 통과시키고 `#exec`/`#include` 같은 서버 지시어가 결합된 구문만 정확히 잡기 위해 `REGEX`를 사용한다.

---

### R-017 · 민감 경로 접근 (`P3`)
- **파일**: `data/postgres-init/rules/g17a/R-017_sensitive_path.sql`
- **1. 탐지해야 하는 공격**: 환경변수(`.env`), Git 저장소(`.git`), 백업 파일(`.bak`, `.sql`), 관리자 경로 등을 탐색해 기밀 정보를 캐내려는 정찰 행위.
- **2. 연산자 표기**:
  ```text
  url_path REGEX 민감경로패턴
  ```
- **3. `민감경로패턴` 조각별 해석** (`(?i)` 대소문자 무시):
  | # | 정규식 조각 | 한국어 해석 | 잡히는 예시 |
  |---|---|---|---|
  | 1 | `/\.env\b` | `/.env` 환경 설정 파일 접근 (`\b`로 단어 끝 구분) | `/.env`, `/.env.local` |
  | 2 | `/\.git(/\|$)` / `/\.aws(/\|$)` / `/\.htaccess` | 숨김 설정·자격증명 폴더 및 파일 (`/` 또는 경로 끝 `$`) | `/.git/config`, `/.aws/credentials`, `/.htaccess` |
  | 3 | `/(wp-admin\|phpmyadmin\|actuator\|server-status\|backup)(/\|$)` | 관리자·모니터링·백업 경로 (뒤에 `/` 또는 끝 `$`만 매칭) | `/actuator/env`, `/backup/` (`/backup-guide`는 미탐지) |
  | 4 | `\.(bak\|sql\|swp)$` | 경로가 `.bak`, `.sql`, `.swp` 백업·덤프 확장자로 끝남(`$`) | `/db_dump.sql`, `/config.bak` |
- **4. 왜 이렇게 탐지하는가**:
  - 경로 대상 정찰이므로 `url_path`만 보며, `(/|$)`와 `$` 경계를 붙여 유사 정상 경로의 오탐을 줄인다.

---

### R-018 · 비허용 HTTP Method (`P3`)
- **파일**: `data/postgres-init/rules/g17a/R-018_disallowed_method.sql`
- **1. 탐지해야 하는 공격**: 웹 앱에서 쓰지 않는 위험·비표준 메서드(`TRACE`, `CONNECT`, `PROPFIND` 등)로 서버 정보를 수집하거나 프록시를 악용하는 시도.
- **2. 연산자 표기**:
  ```text
  http_method NOT IN ('GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'OPTIONS', 'HEAD')
  ```
- **3. 조건 해석**:
  | # | 조건 | 한국어 해석 | 결과 예시 |
  |---|---|---|---|
  | 1 | `NOT IN ('GET','POST','PUT','DELETE','PATCH','OPTIONS','HEAD')` | `http_method` 값이 허용된 7개 표준 메서드 중 **어느 것과도 같지 않으면** 탐지 | `TRACE` → 탐지 / `GET` → 통과 |
- **4. 왜 이렇게 탐지하는가**:
  - 정상 메서드는 7개로 고정되어 있고 비정상 메서드는 공격자가 임의로 만들 수 있으므로, `REGEX`보다 빠르고 명확한 화이트리스트 반전(`NOT IN`)을 쓴다.

---

### R-019 · 악성 스캐너 접근 의심 (`P3`)
- **파일**: `data/postgres-init/rules/g17a/R-019_scanner_ua.sql`
- **1. 탐지해야 하는 공격**: 자동화 취약점 스캐너·공격 도구가 기본 `User-Agent`로 정찰·공격하는 행위.
- **2. 연산자 표기**:
  ```text
  (user_agent   REGEX 스캐너패턴)
  OR (http_headers REGEX '(?im)^user-agent:\s*.*스캐너패턴')
  ```
- **3. `스캐너패턴` 조각별 해석** (`(?i)` 대소문자 무시):
  | # | 정규식 조각 | 한국어 해석 | 잡히는 예시 |
  |---|---|---|---|
  | 1 | `(sqlmap\|nikto\|nmap\|masscan\|nuclei\|gobuster\|dirbuster\|wfuzz\|ffuf\|acunetix\|nessus\|burpcollaborator\|gotestwaf)` | 알려진 취약점 스캐너·공격 도구 시그니처 중 하나 포함 | `sqlmap/1.8.2#stable`, `GoTestWAF/0.5` |
  | 2 | `(?im)^user-agent:\s*.*(위 목록)` | `http_headers`의 `user-agent:` 줄(`^`) 안에 위 도구 시그니처 포함 | `user-agent: nikto/2.1.6` |
- **4. 왜 이렇게 탐지하는가**:
  - 도구 이름 뒤에 버전 번호가 붙어 들어오므로 부분 매칭(`REGEX`)이 필요하며, `user_agent`가 비고 `http_headers`에만 남아있는 경우까지 잡기 위해 두 필드를 `OR`로 본다.

---

### R-020 · 비정상 Host 접근 (`P3`)
- **파일**: `data/postgres-init/rules/g17a/R-020_abnormal_host.sql`
- **1. 탐지해야 하는 공격**: `Host` 헤더를 외부 임의 도메인으로 변조하는 Host Header Injection 공격.
- **2. 연산자 표기**:
  ```text
  (http_headers REGEX     '(?im)^host:\s*\S')
  AND (http_headers NOT REGEX '(?im)^host:\s*(juice-shop|localhost|127\.0\.0\.1|[a-z0-9-]+\.ap-northeast-2\.elb\.amazonaws\.com)(:\d+)?$')
  ```
- **3. 조건 조각별 해석** (`(?im)` 대소문자 무시 + 줄 단위 `^`/`$`):
  | # | 정규식 조각 | 한국어 해석 | 잡히는 / 통과 예시 |
  |---|---|---|---|
  | 1 | `REGEX '(?im)^host:\s*\S'` | `http_headers`에 `host:`로 시작하고 공백 아닌 값(`\S`)이 있는 줄이 **존재**함 | `host: evil.example` → 존재(계속 검사) / `host` 없음 → 미탐지 |
  | 2 | `NOT REGEX '(?im)^host:\s*(juice-shop\|localhost\|127\.0\.0\.1\|[a-z0-9-]+\.ap-northeast-2\.elb\.amazonaws\.com)(:\d+)?$'` | `host:` 값이 허용 호스트(로컬·`juice-shop`·서울 리전 ALB 도메인, 선택적 `:포트` 포함)와 **일치하지 않음** | `host: evil.example` → **탐지** / `host: my-alb-123.ap-northeast-2.elb.amazonaws.com` → 통과 |
- **4. 왜 이렇게 탐지하는가**:
  - 1번(`REGEX`)과 2번(`NOT REGEX`)을 `AND`로 묶어 `host:` 헤더가 아예 없는 로그의 오탐을 막는다.
  - `G-12`에서 ALB가 매일 재생성되어 도메인 숫자가 바뀌므로 고정 문자열 대신 `*.ap-northeast-2.elb.amazonaws.com` 정규식 패턴을 사용한다.

---

### R-021 · 비정상 JWT 탐지 (`P2`)
- **파일**: `data/postgres-init/rules/g17a/R-021_abnormal_jwt.sql`
- **1. 탐지해야 하는 공격**: JWT의 서명 알고리즘을 `none`으로 변조하거나 서명을 지워 인증을 우회하려는 공격.
- **2. 연산자 표기**:
  ```text
  http_headers REGEX '(?m)^(?i:authorization:\s*bearer\s+)(eyJ[A-Za-z0-9_-]*\.eyJ[A-Za-z0-9_-]*\.\s*$|eyJhbGciOiJub25l|[^.\s]+$)'
  ```
- **3. 정규식 조각별 해석** (`(?m)` 줄 단위, `(?i:...)`는 `authorization: bearer` 부분만 대소문자 무시):
  | # | 정규식 조각 | 한국어 해석 | 잡히는 예시 |
  |---|---|---|---|
  | 1 | `^(?i:authorization:\s*bearer\s+)` | 줄 시작이 `authorization: bearer ` (대소문자 무시) | `authorization: Bearer ...` |
  | 2 | `eyJ[A-Za-z0-9_-]*\.eyJ[A-Za-z0-9_-]*\.\s*$` | `헤더.페이로드.` 형태로 **3번째 서명 부분이 비어 있음** | `eyJ... .eyJ... .` (서명 없음) |
  | 3 | `eyJhbGciOiJub25l` | `{"alg":"none`을 Base64URL 인코딩한 문자열 (서명 무효화 공격) | `Bearer eyJhbGciOiJub25lIi...` |
  | 4 | `[^.\s]+$` | 점(`.`)이 하나도 없는 깨진 Bearer 토큰 | `Bearer invalidtoken123` |
- **4. 왜 이렇게 탐지하는가**:
  - 정상 3단 JWT(`header.payload.signature`)는 통과시키고, 실제 JWT 위변조에 쓰이는 3가지 비정상 형태만 정확히 걸러내기 위해 Base64 대소문자를 보존한 `REGEX`를 사용한다.

---

### R-022 · 비정상 Origin 접근 (`P3`)
- **파일**: `data/postgres-init/rules/g17a/R-022_abnormal_origin.sql`
- **1. 탐지해야 하는 공격**: 외부 사이트에서 상태 변경 요청을 보내는 CSRF 및 비인가 크로스 오리진 요청.
- **2. 연산자 표기**:
  ```text
  (http_method  IN        ('POST', 'PUT', 'DELETE', 'PATCH'))
  AND (http_headers REGEX     '(?im)^origin:\s*\S')
  AND (http_headers NOT REGEX '(?im)^origin:\s*https?://(juice-shop|localhost|127\.0\.0\.1|[a-z0-9-]+\.ap-northeast-2\.elb\.amazonaws\.com)(:\d+)?$')
  ```
- **3. 조건 조각별 해석**:
  | # | 조건 조각 | 한국어 해석 | 잡히는 / 통과 예시 |
  |---|---|---|---|
  | 1 | `http_method IN ('POST','PUT','DELETE','PATCH')` | 서버 상태를 바꾸는 요청 메서드일 때만 검사 | `POST` → 검사 / `GET` → 통과 |
  | 2 | `REGEX '(?im)^origin:\s*\S'` | `origin:` 헤더가 실제로 존재할 때만 검사 | `origin: https://evil.com` → 존재 / `origin` 없음 → 통과 |
  | 3 | `NOT REGEX '(?im)^origin:\s*https?://(허용호스트)(:\d+)?$'` | `origin:` 값이 `http://` 또는 `https://` + 허용 도메인(ALB·로컬)과 **일치하지 않음** | `origin: https://evil-csrf.example` → **탐지** |
- **4. 왜 이렇게 탐지하는가**:
  - 3개 조건을 `AND`로 묶어 ① 단순 조회(`GET`) ② `Origin` 헤더가 없는 CLI/서버 간 호출 ③ 정상 ALB 출처 요청의 오탐을 모두 걸러낸다.

---

### R-023 · NoSQL Injection (`P2`)
- **파일**: `data/postgres-init/rules/g17a/R-023_nosqli.sql`
- **1. 탐지해야 하는 공격**: MongoDB 연산자(`$ne`, `$where` 등)나 DB 쿼리 함수를 주입해 인증을 우회하거나 데이터를 조회·삭제하는 공격.
- **2. 연산자 표기**:
  ```text
  (url_path  REGEX NoSQL패턴)
  OR (url_query REGEX NoSQL패턴)
  ```
- **3. `NoSQL패턴` 조각별 해석** (`(?i)` 대소문자 무시):
  | # | 정규식 조각 | 한국어 해석 | 잡히는 예시 |
  |---|---|---|---|
  | 1 | `\$(ne\|gt\|gte\|lt\|lte\|regex\|where\|exists)\b` | `$` 뒤에 MongoDB 비교·실행 연산자(단어 경계 `\b`) | `id[$ne]=null`, `pass[$gt]=` |
  | 2 | `%24(ne\|gt\|gte\|lt\|lte\|regex\|where\|exists)\b` | `$`가 `%24`로 URL 인코딩된 MongoDB 연산자 | `id[%24ne]=null` |
  | 3 | `db\.[a-z0-9_]+\.(find\|insert\|drop\|remove)\(` | `db.<컬렉션명>.find(` 같은 MongoDB JS 쉘 쿼리 호출 | `db.injection.insert({success:1})` |
- **4. 왜 이렇게 탐지하는가**:
  - `$` 하나만 보면 금액(`$10`)에 오탐이 나므로 `$`+MongoDB 연산자 키워드(`\b`) 조합과 `db.<컬렉션>.<메서드>(` 구문만 `REGEX`로 잡는다.

---

### R-024 · 비허용 외부 리다이렉트 (`P2`)
- **파일**: `data/postgres-init/rules/g17a/R-024_open_redirect.sql`
- **1. 탐지해야 하는 공격**: 정상 사이트의 이동 파라미터에 외부 피싱 사이트 주소를 끼워 넣어 사용자를 유도하는 Open Redirect 공격.
- **2. 연산자 표기**:
  ```text
  (url_path  REGEX 리다이렉트패턴)
  OR (url_query REGEX 리다이렉트패턴)
  ```
- **3. `리다이렉트패턴` 조각별 해석** (`(?i)` 대소문자 무시):
  | # | 정규식 조각 | 한국어 해석 | 잡히는 / 통과 예시 |
  |---|---|---|---|
  | 1 | `(redirect\|next\|return\|returnurl\|to\|dest\|target)=` | 이동 주소를 받는 대표적인 리다이렉트 파라미터 이름 + `=` | `to=...`, `redirect=...`, `next=...` |
  | 2 | `(https?(:\|%3a)(//\|%2f%2f) \| // \| %2f%2f)` | 바로 뒤에 외부 프로토콜(`http://`, `https://`) 또는 프로토콜 생략 외부 이동(`//`, `%2f%2f`)이 옴 | `to=https://evil.com` → **탐지** / `to=/home` → 통과 |
- **4. 왜 이렇게 탐지하는가**:
  - 내부 상대 경로(`/home`, `/login`)는 정상 기능이므로 통과시키고, 리다이렉트 파라미터 값이 외부 도메인 이동(`http(s)://`, `//`)을 가리킬 때만 `REGEX`로 탐지한다.
