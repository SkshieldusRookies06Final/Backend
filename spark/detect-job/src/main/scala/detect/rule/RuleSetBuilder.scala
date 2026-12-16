package detect.rule

import java.time.Instant

import detect.model.{DetectRule, RawRuleRow, RuleSet}

/**
 * 날것 행들을 검증해 규칙셋으로 만드는 곳.
 *
 * `RuleSet`(model)은 값만 담고 아무것도 부르지 않게 하려고, 파서 · 서명을 부르는 일을 여기로 뗐다
 * (예전에는 `RuleSet.fromRows`가 파서를 불러 model ↔ rule 순환이 있었다).
 *
 * 갈래는 셋이다: ① `engine = threshold` 인 행 → `thresholdRows`(파서를 거치지 않는다 — G-25a 몫)
 * ② 형식이 맞는 행 → `rules` ③ 형식이 틀린 행 → `rejected`.
 * threshold 행을 파서에 넣지 않는 이유는, 건수 규칙의 조건 JSON이 `window_seconds` · `count` 키를 더 쓰기 때문이다
 * — 한 건 규칙 파서에 넣으면 멀쩡한 행이 rejected가 된다.
 */
object RuleSetBuilder {

  def fromRows(rows: Seq[RawRuleRow], source: RuleSet.Source = RuleSet.Source.Database): RuleSet = {
    val valid      = Vector.newBuilder[DetectRule]
    val rejected   = Vector.newBuilder[DetectRule.RejectedRule]
    val thresholds = Vector.newBuilder[RawRuleRow]
    rows.foreach { row =>
      if (isThreshold(row)) thresholds += row
      else
        DetectRuleParser.fromRow(row) match {
          case Right(rule)   => valid += rule
          case Left(reasons) => rejected += DetectRule.RejectedRule(RuleSet.rowId(row), reasons)
        }
    }
    RuleSet(
      rules = valid.result().sortBy(_.id),             // 대조 순서가 실행마다 흔들리지 않게 id로 고정한다
      rejected = rejected.result(),
      signature = RuleHashing.signatureOf(rows),       // 읽어 온 모든 행으로 만든다(뺀 행 · threshold 행의 수정도 잡으려고)
      loadedAt = Instant.now(),
      source = source,
      thresholdRows = thresholds.result().sortBy(RuleSet.rowId)
    )
  }

  /** `engine`이 `threshold`인 행인가. NULL이면 여기서 걸리지 않고 파서로 가서 rejected가 된다. */
  private[detect] def isThreshold(row: RawRuleRow): Boolean = Option(row.engine).contains("threshold")
}