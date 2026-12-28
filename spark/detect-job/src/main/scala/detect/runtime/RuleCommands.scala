package detect.runtime

import com.fasterxml.jackson.databind.ObjectMapper

import scala.util.Try

/** 규칙 변경 신호 토픽 */
object RuleCommands {

  val RulesChanged: String = "rules_changed"

  private object Holder { val mapper = new ObjectMapper() }

  def isRulesChanged(value: String): Boolean =
    value != null && Try {
      val node = Holder.mapper.readTree(value)
      node != null && node.isObject && Option(node.get("type")).exists(t => t.isTextual && t.asText() == RulesChanged)
    }.getOrElse(false)
}
