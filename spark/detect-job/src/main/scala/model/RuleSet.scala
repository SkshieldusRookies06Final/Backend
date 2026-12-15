package spark.detectmodel.detect.model

import java.time.Instant

/**
 * 한 번 읽어 온 규칙셋 묶음 — 드라이버가 만들어 executor로 브로드캐스트하는 "이번 배치의 규칙 창고".
 *
 * 쓰는 규칙만이 아니라 형식이 틀려 뺀 행(`rejected`)과 서명까지 함께 담는다.
 * 직렬화 가능한 값만 담는다(커넥션 · 설정 · 로더 없음) — executor에서 그대로 쓰여야 하기 때문이다.
 */
final case class RuleSet(
    rules: Vector[DetectRule],                 // 실제로 대조에 쓸 규칙들 — id 오름차순으로 정리되어 있다
    rejected: Vector[DetectRule.RejectedRule], // 형식이 틀려 뺀 행과 그 이유 — 조용히 사라지지 않게 남긴다
    signature: String,                         // 행 전체를 해시한 서명 — 브로드캐스트를 다시 할지 판단하는 기준
    loadedAt: Instant,                         // 이 규칙셋을 읽은 시각 — 로그 · 테스트에서 "언제 것인지" 확인용
    source: RuleSet.Source                     // 이 규칙셋이 이번에 DB에서 온 것인지, 직전 것을 이어 쓰는 것인지
) extends Serializable {

  def size: Int              = rules.size            // 쓸 수 있는 규칙 개수(뺀 행은 세지 않는다)
  def ruleIds: Vector[String] = rules.map(_.id)      // 규칙 번호만 — 로그에 나열할 때 쓴다
  def isEmpty: Boolean       = rules.isEmpty         // 쓸 규칙이 하나도 없는 상태인지
}

object RuleSet {

  sealed trait Source extends Serializable
  object Source {
    /** 이번 배치에서 DB를 읽어 얻은 규칙셋. */
    case object Database extends Source
    /** DB에 닿지 못해 직전에 읽은 규칙셋으로 계속하는 중. */
    case object LastKnownGood extends Source
  }

  /** 날것 행들을 검증해 규칙셋으로 만든다. 못 쓰는 행은 버리지 않고 `rejected`에 이유와 함께 남긴다. */
  def fromRows(rows: Seq[RawRuleRow], source: Source = Source.Database): RuleSet = {
    val rejected = Vector.newBuilder[DetectRule.RejectedRule]
    val valid    = Vector.newBuilder[DetectRule]
    rows.foreach { row =>
      DetectRule.fromRow(row) match {
        case Right(rule)     => valid += rule
        case Left(reasons)   => rejected += DetectRule.RejectedRule(Option(row.id).getOrElse("(id 없음)"), reasons) // id조차 없으면 그렇게 적는다
      }
    }
    RuleSet(
      rules = valid.result().sortBy(_.id),
      rejected = rejected.result(),
      signature = DetectRule.signatureOf(rows),
      loadedAt = Instant.now(),
      source = source
    )
  }
}
