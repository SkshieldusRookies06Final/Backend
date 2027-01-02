package detect.matcher

import detect.rule.RuleHashing

/**
 * 탐지 결과 식별자 `detection_id`를 계산한다(G06b-T-002 · 02-3 「detection_id」).
 *
 * 같은 이벤트 · 같은 규칙 조합이면 언제 다시 계산해도 같은 값이다. 그래서 같은 탐지 결과가 두 번 나가도
 * 알림 처리 작업(G-07)이 `detection_id` 고유 제약으로 한 번만 저장한다.
 */
object DetectionId {

  /**
   * 한 건 규칙의 `detection_id` — `event_id` + `|` + 규칙 번호들(오름차순 · `,` 연결)의 SHA-256 소문자 16진수 64자.
   *
   * 바이트 형식은 고정이다. 바꾸면 이미 저장된 알림과 값이 달라져 같은 탐지 결과가 새 알림으로 또 생긴다.
   * 규칙 번호는 여기서 정렬한다 — 부르는 쪽이 위험 등급 순으로 넘겨도 값이 같다. 규칙 이름은 넣지 않는다.
   */
  def forEvent(eventId: String, ruleIds: Seq[String]): String =
    RuleHashing.sha256Hex(eventId + "|" + ruleIds.sorted.mkString(","))
}
