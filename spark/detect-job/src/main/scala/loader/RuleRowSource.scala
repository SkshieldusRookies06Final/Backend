package spark.detectmodel.detect.loader

import spark.detectmodel.detect.model.RawRuleRow

/**
 * 규칙 행을 읽는 "창구" — 실제로는 PostgreSQL의 `detect_rules` 테이블을 읽는다.
 *
 * 탐지 엔진이 알아야 하는 것은 "규칙을 어디서 읽는가"뿐이고, 그 뒤(행을 규칙으로 바꾸고 서명을 만드는 일)는 몰라도 된다.
 * 그래서 읽는 일만 인터페이스로 떼어 두었다.
 * 테스트는 이 자리에 메모리 구현을 끼워 넣어 행을 더하고 · 고치고 · 지우고 · DB 불통을 흉내 낸다
 * (진짜 DB 없이 "규칙이 바뀌면 다시 배포되는가" 같은 동작을 확인하려는 것).
 * 드라이버에서만 쓰인다. `Serializable`은 일부러 붙이지 않는다 — 구현(`JdbcRuleRowSource`)이 접속 정보
 * (비밀번호 포함)를 들고 있어서, executor로 가는 클로저에 딸려 들어가면 비밀번호째로 직렬화되기 때문이다.
 */
trait RuleRowSource {
  def readRows(): Seq[RawRuleRow]
  def describe: String
}

object RuleRowSource {

  val SelectSql: String =
    "SELECT id, name, engine, source_types, condition::text, on_missing, priority, group_by, description, updated_at " +
      "FROM detect_rules ORDER BY id"
}
