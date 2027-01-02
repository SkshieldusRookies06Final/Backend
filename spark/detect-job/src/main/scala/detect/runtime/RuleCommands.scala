package detect.runtime

import detect.alarm.OpsAlarmSink
import com.fasterxml.jackson.databind.ObjectMapper

import scala.util.Try

/** 규칙 변경 신호 토픽(`DETECT_COMMAND_TOPIC`, 기본값 `rules.changed` — 02-2 토픽 표 · ADR-179)의 메시지를 읽는 법.
 *
 * 이 토픽에는 규칙 저장 API(백엔드)만 쓰고, 내용은 규칙 변경 신호 하나뿐이다(02-2). 그래서 **어떤 메시지가 오든 다시 읽는다.**
 * 다시 읽기는 몇 번을 해도 결과가 같고(서명이 같으면 파싱 · 재배포를 하지 않는다), 모양이 틀린 진짜 신호를 걸러 버리면
 * 규칙 변경이 조용히 반영되지 않기 때문이다 — 놓치는 쪽보다 한 번 더 읽는 쪽이 안전하다.
 * 모양으로 거르는 것은 보안 장치도 아니다 — 이 토픽에 쓸 수 있는 쪽은 모양을 맞춰 보낼 수 있다. 막는 것은 토픽의 쓰기 권한이다.
 *
 * 약속한 모양(`type`이 `rules_changed`인 JSON 객체)이 아닌 메시지는 보내는 쪽의 실수이거나 쓸 수 없어야 할 쪽이 쓴 것이라
 * 사람이 봐야 한다 — 다시 읽되 운영 경보 `detect_rules_changed_unexpected`를 낸다(`RulesChangedWatcher`).
 * 메시지의 나머지 칸(`at` · `rule_ids` 등)은 믿지 않는다. 무엇이 바뀌었는지는 언제나 탐지 규칙 테이블이 정본이다.
 *
 * 메시지 모양(백엔드가 보낸다): `{"type": "rules_changed", "at": "2026-12-19T07:00:00Z", "rule_ids": ["R-001"]}`
 */
object RuleCommands {

  val RulesChanged: String    = "rules_changed"
  val UnexpectedAlarm: String = "detect_rules_changed_unexpected"

  /** 배치 하나에 받는 메시지 수의 상한 — 신호는 어차피 하나로 합쳐지고, 폭주해도 드라이버 메모리가 한없이 늘지 않게 한다. */
  val MaxMessagesPerBatch: Long = 100L

  /** 메시지 하나에서 읽는 글자 수의 상한 — 신호는 몇백 자다. 이보다 길면 읽다 자르고 약속한 모양이 아닌 것으로 본다. */
  val MaxMessageChars: Int = 65536

  private object Holder { val mapper = new ObjectMapper() }

  /** 한 번에 받은 메시지 묶음 — 몇 건이 왔고, 그 가운데 약속한 모양이 아닌 것은 무엇인가. */
  final case class Received(count: Int, unexpected: Vector[String]) {
    def shouldReload: Boolean = count > 0   // 한 건이라도 오면 다시 읽는다(모양과 상관없이)
  }

  def inspect(values: Seq[String]): Received =
    Received(values.size, values.filterNot(isRulesChanged).toVector)

  /** 약속한 모양인가 — `type`이 `rules_changed`인 JSON 객체이고 글자 수 상한 안이다. 다시 읽을지가 아니라 경보할지를 가른다. */
  def isRulesChanged(value: String): Boolean =
    value != null && value.length <= MaxMessageChars && Try {
      val node = Holder.mapper.readTree(value)
      node != null && node.isObject && Option(node.get("type")).exists(t => t.isTextual && t.asText() == RulesChanged)
    }.getOrElse(false)

  /**
   * 경보 · 로그에 싣는 값 — 길면 자르고, 줄바꿈 같은 제어 문자는 역슬래시 꼴의 글자(줄바꿈은 역슬래시와 n, 그 밖은 역슬래시 u와 네 자리 16진수)로 바꾼다.
   * 아무 값이나 올 수 있으므로, 값 안의 줄바꿈으로 로그에 가짜 줄을 만들지 못하게 한다(로그 위조).
   */
  def preview(value: String, max: Int = 200): String =
    if (value == null) "null"
    else escapeControls(if (value.length <= max) value else value.take(max) + "…")

  private def escapeControls(text: String): String = {
    val out = new StringBuilder(text.length)
    text.foreach {
      case '\n' => out.append("\\n")
      case '\r' => out.append("\\r")
      case '\t' => out.append("\\t")
      // 0x7f(DEL) · 0x2028 · 0x2029(줄 구분자)도 줄을 나누거나 화면을 흐트러뜨릴 수 있다. 소스에 유니코드 이스케이프를 쓰지 않으려고 번호로 견준다
      case c if c < ' ' || c.toInt == 0x7f || c.toInt == 0x2028 || c.toInt == 0x2029 => out.append("\\u").append(f"${c.toInt}%04x")
      case c => out.append(c)
    }
    out.toString
  }
}

/**
 * 규칙 변경 토픽의 배치를 받아 다시 읽을지 정하고, 약속한 모양이 아닌 메시지에 경보를 낸다.
 *
 * 경보는 그런 메시지가 **이어지는 동안 한 번**이다(폭주해도 경보가 쏟아지지 않게) — 약속대로인 메시지만 온 배치가 오면 끝나고,
 * 그 뒤에 또 오면 다시 한 번 낸다. 이어지는 동안의 배치는 경고 로그 한 줄씩만 남긴다.
 * 규칙 변경 질의의 `foreachBatch`에서만 부른다(한 스레드).
 */
final class RulesChangedWatcher(alarms: OpsAlarmSink = OpsAlarmSink.OperationLog) {
  import RuleCommands._

  @volatile private var alarming = false

  /** @return 다시 읽어야 하면 true(한 건이라도 왔으면) */
  def receive(batchId: Long, values: Seq[String]): Boolean = {
    val received = inspect(values)
    if (received.unexpected.nonEmpty) {
      val detail = s"${received.unexpected.size}건 · 첫 값: ${preview(received.unexpected.head)}"
      if (!alarming) {
        alarming = true
        alarms.alarm(
          UnexpectedAlarm,
          s"규칙 변경 토픽에 약속한 모양(type = $RulesChanged)이 아닌 메시지가 왔다 — $detail. " +
            "보내는 쪽의 실수이거나 이 토픽에 쓸 수 없어야 할 쪽이 쓴 것일 수 있다(토픽의 쓰기 권한 확인). 규칙은 그래도 다시 읽는다."
        )
      } else OpsAlarmSink.logger.warn(s"[rules.changed $batchId] 약속한 모양이 아닌 메시지가 이어진다 — $detail")
    } else if (received.shouldReload) alarming = false   // 약속대로인 메시지만 온 배치 — 이어지던 구간이 끝났다
    received.shouldReload
  }
}
