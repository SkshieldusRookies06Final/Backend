package detect.config

/**
 * 규칙 DB(PostgreSQL) 접속 정보 묶음
 *
 * 탐지 엔진은 규칙을 DB에서 읽기만 하므로, 여기 담을 것은 "어디에 · 누구로 · 얼마나 기다리며 붙을지"뿐이다.
 */
final case class DbSettings
(
   url: String,                            // 접속 주소 — 예: jdbc:postgresql://localhost:5432/zerolog
   user: String,                           // 붙을 DB 계정 이름
   password: String,                       // 계정 비밀번호 — 로그 · 설명문에는 절대 싣지 않는다
   connectTimeoutSeconds: Int = 5)         // 붙는 데 · 질의하는 데 최대 몇 초까지 기다릴지(기본 5초, 넘기면 예외 → 불통으로 처리)
{
    def describe: String = s"$url (user=$user)"

    override def toString: String =
      s"DbSettings(url=$url, user=$user, password=***, connectTimeoutSeconds=$connectTimeoutSeconds)"
}
