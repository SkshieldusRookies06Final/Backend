package spark.detectmodel.detect.loader

import java.sql.{Connection, DriverManager, ResultSet}
import java.util.Properties

import scala.util.control.NonFatal

import spark.detectmodel.detect.model.RawRuleRow

/**
 * JDBC로 `detect_rules`를 읽는 실제 구현. `RuleRowSource.SelectSql` 하나만 실행한다.
 *
 * 커넥션은 드라이버에서 한 번 열고 한 번 닫는다(행 · 파티션마다 열지 않는다 — G-06a 제약).
 * 이 객체는 executor로 가지 않는다: 행은 드라이버가 읽어 `RuleSet`으로 브로드캐스트된다.
 * 그래서 여기서는 "빨리 · 안전하게 한 번 읽고 확실히 닫는 일"에만 집중한다.
 */
final class JdbcRuleRowSource(settings: DbSettings) extends RuleRowSource {   // settings: 어느 DB에 붙을지 — 주소 · 계정 · 타임아웃을 담은 값

  override def describe: String = settings.describe

  override def readRows(): Seq[RawRuleRow] = {

    Class.forName("org.postgresql.Driver")

    val props = new Properties()
    props.setProperty("user", settings.user)
    props.setProperty("password", settings.password)
    props.setProperty("connectTimeout", settings.connectTimeoutSeconds.toString)
    props.setProperty("loginTimeout", settings.connectTimeoutSeconds.toString)
    props.setProperty("ApplicationName", "detect-engine")

    var connection: Connection = null
    try {
      connection = DriverManager.getConnection(settings.url, props)
      connection.setReadOnly(true)
      connection.setAutoCommit(false)

      val statement = connection.prepareStatement(
        RuleRowSource.SelectSql,
        ResultSet.TYPE_FORWARD_ONLY,
        ResultSet.CONCUR_READ_ONLY
      )
      try {
        statement.setFetchSize(500)
        statement.setQueryTimeout(settings.connectTimeoutSeconds)
        val rs = statement.executeQuery()
        try readAll(rs)
        finally rs.close()
      } finally statement.close()
    } finally {
      if (connection != null) {
        try connection.rollback()
        catch { case NonFatal(_) => () }
        try connection.close()
        catch { case NonFatal(_) => () }
      }
    }
  }

  private def readAll(rs: ResultSet): Vector[RawRuleRow] = {
    val rows = Vector.newBuilder[RawRuleRow]
    while (rs.next()) {
      rows += RawRuleRow(
        id = rs.getString("id"),
        name = rs.getString("name"),
        engine = rs.getString("engine"),
        sourceTypes = readTextArray(rs, "source_types"),
        conditionText = rs.getString("condition"),
        onMissing = Option(rs.getString("on_missing")).map(_.trim).filter(_.nonEmpty),
        priority = rs.getString("priority"),
        groupBy = rs.getString("group_by"),
        description = Option(rs.getString("description")),
        updatedAt = Option(rs.getTimestamp("updated_at")).map(_.toInstant)
      )
    }
    rows.result()
  }

  /**
   * `source_types` 같은 text[] 열 읽기 — NULL이면 빈 목록, 읽은 배열은 다 쓴 뒤 반드시 free()로 돌려준다.
   */
  private def readTextArray(rs: ResultSet, label: String): Vector[String] =
    Option(rs.getArray(label)) match {
      case None => Vector.empty
      case Some(sqlArray) =>
        try
          sqlArray.getArray.asInstanceOf[Array[AnyRef]].toVector
            .map(value => Option(value).map(_.toString).getOrElse(""))   // NULL 원소는 빈 문자열로(파서가 rejected로 만든다)
        finally sqlArray.free()
    }
}
