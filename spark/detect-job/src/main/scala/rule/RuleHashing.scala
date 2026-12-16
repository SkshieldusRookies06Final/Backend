package spark.detectmodel.detect.rule

import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.time.Instant
import java.time.format.DateTimeFormatter

import spark.detectmodel.detect.model.RawRuleRow

/**
 * 규칙셋 서명(해시)과 탐지 식별자 해시를 만드는 곳.
 *
 * "규칙이 바뀌었나?"를 행 하나하나 비교하지 않고 값 하나(64자 문자열)로 비교하려고 서명을 쓴다.
 * 서명이 같으면 브로드캐스트를 다시 하지 않고, 다르면 executor에 새 규칙을 내보낸다.
 * 해시 계산 규칙이 흔들리면 바뀐 것이 없는데도 매 배치 재배포가 일어나므로, 만드는 방식을 여기 한 곳에 고정해 둔다.
 */
private[detect] object RuleHashing {

  // ---------------------------------------------------------------------------
  // 규칙셋 서명(해시) — 추가 · 수정 · 삭제를 모두 잡는다
  // ---------------------------------------------------------------------------

  /**
   * 읽어 온 규칙 행 전체(형식 틀린 행 포함)의 서명. 한 행이라도 더하거나 고치거나 지우면 값이 달라진다.
   *
   * 행은 `id` 오름차순으로 놓고, 열 값을 구분자로 이어 붙여 SHA-256 16진수 64자로 만든다.
   * `condition`은 DB가 준 `::text` 그대로 쓴다(JSONB라 표기가 정규화되어 있다).
   */
  def signatureOf(rows: Seq[RawRuleRow]): String = {
    // 값 안에 섞일 일이 없는 제어문자를 구분자로 쓴다 — 값 자체에 쉼표 · 줄바꿈이 있어도
    // 서로 다른 두 행이 같은 문자열로 이어 붙는 일이 생기지 않는다
    val recordSep = '\u001e'   // 행과 행 사이 구분자
    val fieldSep  = '\u001f'   // 열과 열 사이 구분자
    val canonical = rows
      .sortBy(_.id)            // DB가 순서를 바꿔 줘도 서명이 흔들리지 않게 id로 정렬한다
      .map { row =>
        Vector(
          text(row.id),
          text(row.name),
          text(row.engine),
          row.sourceTypes.mkString(","),                                      // 배열은 쉼표로 펴서 한 칸으로 만든다
          text(row.conditionText),
          row.onMissing.getOrElse("\u0000"),                                  // None과 빈 문자열을 구분하려고 NUL을 쓴다
          text(row.priority),
          text(row.groupBy),
          row.description.getOrElse("\u0000"),
          row.updatedAt.map(formatInstant).getOrElse("\u0000")
        ).mkString(fieldSep.toString)
      }
      .mkString(recordSep.toString)

    // 앞에 판(version) 표시를 붙인다 — 나중에 서명 만드는 방식을 바꿔도 예전 서명과 우연히 같아지지 않게
    sha256Hex("detect-rules-v1" + recordSep + canonical)
  }

  /** 문자열 → SHA-256 16진수 소문자 64자. */
  def sha256Hex(text: String): String = {
    val digest = MessageDigest.getInstance("SHA-256")
    val bytes  = digest.digest(text.getBytes(StandardCharsets.UTF_8))   // 인코딩을 고정해야 플랫폼이 달라도 같은 값이 나온다
    val sb     = new StringBuilder(bytes.length * 2)
    bytes.foreach(b => sb.append(f"${b & 0xff}%02x"))                   // 바이트를 부호 없이 두 자리 16진수로
    sb.toString()
  }

  /** `detection_id`의 입력은 `event_id + '|' + 규칙 번호(오름차순, ',' 연결)`이다(`02-3_Alert.md`). */
  def detectionId(eventId: String, matchedRuleIds: Seq[String]): String =
    sha256Hex(eventId + "|" + matchedRuleIds.sorted.mkString(","))   // 규칙 순서가 달라도 같은 탐지 건은 같은 id가 되게 정렬
  // (같은 이벤트 + 같은 규칙 묶음 = 같은 탐지 건 → 재처리해도 중복이 늘지 않는다)

  /** 시각을 ISO 형식 문자열로 고정한다 — 서명에 시각이 들어가므로 표기가 실행 환경에 따라 달라지면 안 된다. */
  def formatInstant(instant: Instant): String =
    DateTimeFormatter.ISO_INSTANT.format(instant)

  /** NULL을 서명용 글자로 바꾼다 — null과 빈 문자열이 같은 값으로 뭉개지지 않게 서로 다른 표시를 준다. */
  private def text(value: String): String = if (value == null) "\u0000" else value
}
