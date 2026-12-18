package detect.model

import java.time.Instant

/**
 * 한 번 읽어 온 규칙셋 묶음 — 드라이버가 만들어 executor로 브로드캐스트하는 "이번 배치의 규칙 창고".
 *
 * 쓰는 규칙만이 아니라 형식이 틀려 뺀 행(`rejected`)과 서명까지 함께 담는다.
 */
final case class RuleSet(
    rules: Vector[DetectRule],                        // 실제로 대조에 쓸 규칙들(simple) — id 오름차순으로 정리되어 있다
    rejected: Vector[DetectRule.RejectedRule],        // 형식이 틀려 뺀 행과 그 이유 — 조용히 사라지지 않게 남긴다
    signature: String,                                // 행 전체를 해시한 서명 — 브로드캐스트를 다시 할지 판단하는 기준
    loadedAt: Instant,                                // 이 규칙셋을 읽은 시각 — 로그 · 테스트에서 "언제 것인지" 확인용
    source: RuleSet.Source,                           // 이 규칙셋이 이번에 DB에서 온 것인지, 직전 것을 이어 쓰는 것인지
    thresholdRows: Vector[RawRuleRow] = Vector.empty  // engine = threshold 인 날것 행 — G-25a가 가져다 쓴다(여기서 파싱하지 않는다)
) extends Serializable {

  def size: Int               = rules.size            // 쓸 수 있는 규칙 개수(뺀 행 · threshold 행은 세지 않는다)
  def ruleIds: Vector[String] = rules.map(_.id)       // 규칙 번호만 — 로그에 나열할 때 쓴다
  def isEmpty: Boolean        = rules.isEmpty         // 대조할 simple 규칙이 하나도 없는 상태인지

  /**
   * 대조 루프가 도는 규칙 — `engine`이 `simple`인 것만.
   * 이벤트마다 걸러 새 목록을 만들지 않도록 한 번만 만든다. `@transient`라 브로드캐스트에 실리지 않고,
   * executor마다 처음 쓸 때 한 번 만들어 그 브로드캐스트가 살아 있는 동안 다시 쓴다.
   */
  @transient lazy val simpleRules: Vector[DetectRule] = rules.filter(_.engine == "simple")

  def thresholdCount: Int          = thresholdRows.size                        // 모아 둔 threshold 행 개수
  def thresholdIds: Vector[String] = thresholdRows.map(RuleSet.rowId)          // threshold 행 번호 — 로그에 나열할 때 쓴다
  def hasThresholds: Boolean       = thresholdRows.nonEmpty                    // threshold 행이 하나라도 있는지
  def totalRows: Int               = size + rejected.size + thresholdCount     // 읽어 온 행 전체 — 서명 입력과 같은 범위

  /**
   * 가장 최근에 고친 규칙의 번호와 그 `updated_at` — 고친 규칙이 탐지 작업에 반영됐는지 로그로 확인하는 데 쓴다.
   * 쓰는 규칙(simple)과 threshold 행을 함께 본다. `updated_at`이 하나도 없으면 None.
   */
  def lastUpdated: Option[(String, Instant)] = {
    val stamps = rules.flatMap(r => r.updatedAt.map(r.id -> _)) ++ thresholdRows.flatMap(r => r.updatedAt.map(RuleSet.rowId(r) -> _))
    if (stamps.isEmpty) None else Some(stamps.maxBy(_._2))
  }
}

object RuleSet {
  sealed trait Source extends Serializable

  object Source {
    case object Database extends Source
    case object LastKnownGood extends Source
  }

  private[detect] def rowId(row: RawRuleRow): String = Option(row.id).getOrElse("null")
}