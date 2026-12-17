package detect.loader
import detect.model.RawRuleRow


/**
 * 규칙 행을 읽는 "창구" — 실제로는 PostgreSQL의 `detect_rules` 테이블을 읽는다.
 *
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
