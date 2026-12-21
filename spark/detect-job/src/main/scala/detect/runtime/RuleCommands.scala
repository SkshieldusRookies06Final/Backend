package detect.runtime

import com.fasterxml.jackson.databind.ObjectMapper

import scala.util.Try

/**
 * 규칙 변경 신호 토픽(`DETECT_COMMAND_TOPIC`, 기본값 `rules.changed` — 02-2 토픽 표 · ADR-179)의 메시지를 읽는 법.
 *
 * 이 토픽은 이름이 범용이라 다른 명령도 올 수 있다. 그래서 `type`이 `rules_changed`인 메시지에만 반응하고,
 * 다른 명령 · JSON이 아닌 값 · `type`이 없는 값은 조용히 무시한다(탐지 작업이 받을 명령이 아니다).
 *
 * 메시지의 나머지 칸(`at` · `rule_ids` 등)은 믿지 않는다. 신호는 "다시 읽어라"라는 뜻뿐이고,
 * 무엇이 바뀌었는지는 언제나 탐지 규칙 테이블이 정본이다 — 그래서 신호가 겹치거나 순서가 바뀌어도 결과가 같다.
 *
 * 메시지 모양(백엔드가 보낸다): `{"type": "rules_changed", "at": "2026-12-19T07:00:00Z", "rule_ids": ["R-001"]}`
 */
object RuleCommands {

  val RulesChanged: String = "rules_changed"

  private object Holder { val mapper = new ObjectMapper() }

  /** 이 메시지가 "규칙이 바뀌었다" 신호인지. */
  def isRulesChanged(value: String): Boolean =
    value != null && Try {
      val node = Holder.mapper.readTree(value)
      node != null && node.isObject && Option(node.get("type")).exists(t => t.isTextual && t.asText() == RulesChanged)
    }.getOrElse(false)
}
