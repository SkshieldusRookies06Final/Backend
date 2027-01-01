package detect.loader

import detect.model.RuleSet

// sealed : 이 파일 안에서만 이 타입을 상속할 수 있다는 뜻
sealed trait RefreshResult

/** Refresh의 결과로 나올 수 있는 3가지 **/
object RefreshResult {
  final case class Loaded(ruleSet: RuleSet, changed: Boolean) extends RefreshResult
  final case class KeptLastKnownGood(ruleSet: RuleSet, error: Throwable) extends RefreshResult
  final case class ColdStart(error: Throwable) extends RefreshResult
}