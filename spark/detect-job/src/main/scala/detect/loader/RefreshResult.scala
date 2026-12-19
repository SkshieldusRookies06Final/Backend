package detect.loader

import detect.model.RuleSet


sealed trait RefreshResult

object RefreshResult {
  final case class Loaded(ruleSet: RuleSet, changed: Boolean) extends RefreshResult
  final case class KeptLastKnownGood(ruleSet: RuleSet, error: Throwable) extends RefreshResult
  final case class ColdStart(error: Throwable) extends RefreshResult
}