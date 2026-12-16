package spark.detectmodel.detect.model

import java.time.Instant

import spark.detectmodel.detect.rule.{DetectRuleParser, RuleHashing}

/**
 * 한 번 읽어 온 규칙셋 묶음 — 드라이버가 만들어 executor로 브로드캐스트하는 "이번 배치의 규칙 창고".
 *
 * 쓰는 규칙만이 아니라 형식이 틀려 뺀 행(`rejected`)과 서명까지 함께 담는다.
 * 건수를 세는 규칙(`engine = threshold`)은 조건 모양도 평가 방식도 달라 한 건 규칙(`simple`)과 섞지 않고
 * `thresholdRows`에 날것 행 그대로 모아 둔다(G-25 `threshold` 규칙 분리). 파싱 · 평가는 G-25a가 자기 몫으로 맡는다.
 * 직렬화 가능한 값만 담는다(커넥션 · 설정 · 로더 없음) — executor에서 그대로 쓰여야 하기 때문이다.
 */
final case class RuleSet(
    rules: Vector[DetectRule],                 // 실제로 대조에 쓸 규칙들(simple) — id 오름차순으로 정리되어 있다
    rejected: Vector[DetectRule.RejectedRule], // 형식이 틀려 뺀 행과 그 이유 — 조용히 사라지지 않게 남긴다
    signature: String,                         // 행 전체를 해시한 서명 — 브로드캐스트를 다시 할지 판단하는 기준
    loadedAt: Instant,                         // 이 규칙셋을 읽은 시각 — 로그 · 테스트에서 "언제 것인지" 확인용
    source: RuleSet.Source,                    // 이 규칙셋이 이번에 DB에서 온 것인지, 직전 것을 이어 쓰는 것인지
    thresholdRows: Vector[RawRuleRow] = Vector.empty // engine = threshold 인 날것 행 — G-25a가 가져다 쓴다(여기서 파싱하지 않는다)
) extends Serializable {

  def size: Int               = rules.size            // 쓸 수 있는 규칙 개수(뺀 행 · threshold 행은 세지 않는다)
  def ruleIds: Vector[String] = rules.map(_.id)       // 규칙 번호만 — 로그에 나열할 때 쓴다
  def isEmpty: Boolean        = rules.isEmpty         // 대조할 simple 규칙이 하나도 없는 상태인지

  def thresholdCount: Int          = thresholdRows.size                        // 모아 둔 threshold 행 개수(G-25a 몫)
  def thresholdIds: Vector[String] = thresholdRows.map(RuleSet.rowId)          // threshold 행 번호 — 로그에 나열할 때 쓴다
  def hasThresholds: Boolean       = thresholdRows.nonEmpty                    // threshold 행이 하나라도 있는지
  def totalRows: Int               = size + rejected.size + thresholdCount     // 읽어 온 행 전체 — 서명 입력과 같은 범위
}

object RuleSet {

  sealed trait Source extends Serializable
  object Source {
    /** 이번 배치에서 DB를 읽어 얻은 규칙셋. */
    case object Database extends Source
    /** DB에 닿지 못해 직전에 읽은 규칙셋으로 계속하는 중. */
    case object LastKnownGood extends Source
  }

  /**
   * 날것 행들을 검증해 규칙셋으로 만든다. 못 쓰는 행은 버리지 않고 `rejected`에 이유와 함께 남긴다.
   *
   * 갈래는 셋이다: ① `engine = threshold` 인 행 → `thresholdRows`(파서를 거치지 않는다) ② 형식이 맞는 행 → `rules`
   * ③ 형식이 틀린 행 → `rejected`. threshold 행을 파서에 넣지 않는 이유는, 건수 규칙의 조건 JSON이
   * `window_seconds` · `count` 키를 더 쓰기 때문이다 — 한 건 규칙 파서에 넣으면 멀쩡한 행이 rejected가 된다.
   */
  def fromRows(rows: Seq[RawRuleRow], source: Source = Source.Database): RuleSet = {
    val valid      = Vector.newBuilder[DetectRule]
    val rejected   = Vector.newBuilder[DetectRule.RejectedRule]
    val thresholds = Vector.newBuilder[RawRuleRow]
    rows.foreach { row =>
      if (isThreshold(row)) thresholds += row          // 건수 규칙은 모아만 두고 G-25a에 넘긴다
      else
        DetectRuleParser.fromRow(row) match {
          case Right(rule)   => valid += rule          // 형식이 맞은 행만 대조에 쓴다
          case Left(reasons) => rejected += DetectRule.RejectedRule(RuleSet.rowId(row), reasons) // id조차 없으면 그렇게 적는다
        }
    }
    RuleSet(
      rules = valid.result().sortBy(_.id),           // 대조 순서가 실행마다 흔들리지 않게 id로 고정한다
      rejected = rejected.result(),
      signature = RuleHashing.signatureOf(rows),     // 서명은 "읽어 온 모든 행"으로 만든다(뺀 행 · threshold 행의 수정도 잡으려고)
      loadedAt = Instant.now(),
      source = source,
      thresholdRows = thresholds.result().sortBy(rowId) // 모아 둔 행도 순서가 흔들리지 않게 id로 정렬
    )
  }

  /**
   * `engine` 이 `threshold` 인 행인가.
   *
   * `engine` 은 DB에서 NULL 일 수 있어(`RawRuleRow.engine`은 검사 전 값) `Option`으로 감싼다 — 그런 행은
   * 여기서 걸리지 않고 파서로 가서 "engine 'null' 은 …" 이라는 이유로 `rejected`가 된다.
   */
  private[model] def isThreshold(row: RawRuleRow): Boolean = Option(row.engine).contains("threshold")

  /** 행 번호 — id 가 NULL 인 행도 로그에 적을 수 있게 글자로 바꾼다. */
  private[model] def rowId(row: RawRuleRow): String = Option(row.id).getOrElse("(id 없음)")
}
