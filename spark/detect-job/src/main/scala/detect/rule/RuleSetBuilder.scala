package detect.rule

import java.time.Instant

import detect.model.{DetectRule, RawRuleRow, RuleSet}

/**
 * 날것 행들이 검증을 거친 후, 규칙행이 되어 규칙셋으로 만들어지는 곳.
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
      rules = valid.result().sortBy(_.id),
      rejected = rejected.result(),
      signature = RuleHashing.signatureOf(rows),
      loadedAt = Instant.now(),
      source = source,
      thresholdRows = thresholds.result().sortBy(RuleSet.rowId)
    )
  }

  /** `engine`이 `threshold`인 행인가. NULL이면 여기서 걸리지 않고 파서로 가서 rejected가 된다. */
  private[detect] def isThreshold(row: RawRuleRow): Boolean = Option(row.engine).contains("threshold")
}