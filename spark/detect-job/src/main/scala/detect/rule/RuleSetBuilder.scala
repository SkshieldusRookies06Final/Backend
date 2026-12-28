package detect.rule

import java.time.Instant

import scala.util.control.NonFatal

import detect.model.{DetectRule, RawRuleRow, RuleSet}

/** 날것 행들이 검증을 거친 후, 규칙행이 되어 규칙셋으로 만들어지는 곳. */
object RuleSetBuilder {

  /**
   * `signature`는 부르는 쪽이 이미 계산했으면 넘겨 같은 해시를 두 번 만들지 않는다(`RuleLoader.refresh`).
   * 반드시 `RuleHashing.signatureOf(rows)`와 같은 값이어야 한다.
   */
  def fromRows(
      rows: Seq[RawRuleRow],
      source: RuleSet.Source = RuleSet.Source.Database,
      signature: Option[String] = None
  ): RuleSet = {
    val valid      = Vector.newBuilder[DetectRule]
    val rejected   = Vector.newBuilder[DetectRule.RejectedRule]
    val thresholds = Vector.newBuilder[RawRuleRow]
    rows.foreach { row =>
      if (isThreshold(row)) thresholds += row
      else
        // 예상 못 한 예외도 그 행만 뺀다 — 밖으로 새면 규칙 전체를 못 읽고, `RuleLoader`가 DB 불통으로 잘못 알린다
        try DetectRuleParser.fromRow(row) match {
          case Right(rule)   => valid += rule
          case Left(reasons) => rejected += DetectRule.RejectedRule(RuleSet.rowId(row), reasons)
        } catch {
          case NonFatal(e) =>
            rejected += DetectRule.RejectedRule(RuleSet.rowId(row), Vector(s"규칙을 읽다 예외가 났다: ${e.getClass.getSimpleName}"))
        }
    }
    RuleSet(
      rules = valid.result().sortBy(_.id),
      rejected = rejected.result(),
      signature = signature.getOrElse(RuleHashing.signatureOf(rows)),
      loadedAt = Instant.now(),
      source = source,
      thresholdRows = thresholds.result().sortBy(RuleSet.rowId)
    )
  }

  /** `engine`이 `threshold`인 행인가. NULL이면 여기서 걸리지 않고 파서로 가서 rejected가 된다. */
  private[detect] def isThreshold(row: RawRuleRow): Boolean = Option(row.engine).contains("threshold")
}