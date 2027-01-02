package detect.loader
import detect.config.DbSettings
import detect.model.RawRuleRow

import java.sql.{Connection, DriverManager, ResultSet}
import java.util.Properties

import scala.util.control.NonFatal

/** 규칙 DB에 접근하여 현재 규칙들의 설정을 가져오는 역할 */
final class JdbcRuleRowSource(settings: DbSettings) extends RuleRowSource {

  override def describe: String = settings.describe

  /** 규칙DB에서 규칙을 읽어오는 전체 과정 */
  override def readRows(): Seq[RawRuleRow] = {

    Class.forName("org.postgresql.Driver")

    val props = new Properties()
    props.setProperty("user", settings.user)
    props.setProperty("password", settings.password)
    props.setProperty("connectTimeout", settings.connectTimeoutSeconds.toString)
    props.setProperty("loginTimeout", settings.connectTimeoutSeconds.toString)
    // 답이 끊긴 채 끝없이 기다리지 않게 한다(기본값은 무한) — 여기서 멈추면 규칙 갱신이 경보도 없이 멈춘다.
    // 질의 제한(setQueryTimeout)보다 길게 두어 평소에는 질의 제한이 먼저 걸린다. 단위는 초.
    props.setProperty("socketTimeout", (settings.connectTimeoutSeconds * 2).toString)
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

  /** 규칙DB에 있는 규칙 전체 읽기 */
  private def readAll(rs: ResultSet): Vector[RawRuleRow] = {
    val rows = Vector.newBuilder[RawRuleRow]
    while (rs.next()) {
      rows += RawRuleRow(
        id = rs.getString("id"),
        engine = rs.getString("engine"),
        sourceTypes = readTextArray(rs, "source_types"),
        conditionText = rs.getString("condition"),
        onMissing = Option(rs.getString("on_missing")).map(_.trim).filter(_.nonEmpty),
        priority = rs.getString("priority"),
        groupBy = rs.getString("group_by"),
        updatedAt = Option(rs.getTimestamp("updated_at")).map(_.toInstant)
      )
    }
    rows.result()
  }

  /** 배열 형태의 데이터를 읽을 때, 공통 사용 (단, 배열로 공간을 줬기에 free()를 반드시 포함시켜준다.) */
  private def readTextArray(rs: ResultSet, label: String): Vector[String] =
    Option(rs.getArray(label)) match {
      case None => Vector.empty
      case Some(sqlArray) =>
        try
          sqlArray.getArray.asInstanceOf[Array[AnyRef]].toVector
            .map(value => Option(value).map(_.toString).getOrElse(""))
        finally sqlArray.free()
    }
}
