package detect.matcher

import detect.matcher.MinimalMatcher.RuleMatch

/**
 * 걸린 규칙 목록(`matched_rules`)의 차례와 대표 규칙 — G06b-T-001.
 *
 * 차례는 위험 등급 높은 순(P1 → P2 → P3), 같으면 규칙 번호 순이다. 맨 앞이 대표 규칙이고,
 * 탐지 결과의 `rule_id` · `priority` · `group`과 메시지 키가 대표 규칙의 것이다(02-3 「걸린 규칙 목록」).
 *
 * 위험 등급은 글자 그대로 비교한다 — 허용 값이 P1 · P2 · P3뿐이라(`DetectRule.AllowedPriorities`, 파서가 막는다)
 * 글자 순서가 곧 위험 순서다. enum은 두지 않는다(작업 문서 제약 — 정렬 정의로 결정성을 얻는다).
 * 규칙 번호는 규칙셋 안에서 겹치지 않으므로, 걸린 규칙들의 차례는 들어온 순서와 상관없이 하나로 정해진다.
 */
object MatchedRules {

  /** 위험 등급 → 규칙 번호 순으로 놓는다. 들어온 순서는 결과에 영향을 주지 않는다. */
  def ordered(matches: Seq[RuleMatch]): Vector[RuleMatch] =
    matches.sortBy(m => (m.priority, m.ruleId)).toVector

  /** 대표 규칙 — 차례의 맨 앞. 걸린 규칙이 없으면 None. */
  def representative(matches: Seq[RuleMatch]): Option[RuleMatch] =
    ordered(matches).headOption
}
