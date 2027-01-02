package detect.matcher

import detect.matcher.MinimalMatcher.RuleMatch

/** 규칙들의 우선 순위 및 대표 규칙
 *
 * 규칙의 우선 순위는 2가지로 나뉜다.
 *
 * 1차 : 위험 등급 ( P1, P2, P3 )
 * 2차 : 규칙 번호 ( 1, 2, 3, 4, 5 ) 등 순서
 *
 * 대표 규칙이란, 걸린 규칙들 중 가장 높은 우선순위를 가진 규칙으로써 알람 생성에 사용되는 규칙이다. */
object MatchedRules {

  // 위험 등급, 규칙 번호 순으로 재정렬
  def ordered(matches: Seq[RuleMatch]): Vector[RuleMatch] =
    matches.sortBy(m => (m.priority, m.ruleId)).toVector

  // 재정렬된 값을 활용하여 가장 높은 순위인 대표 규칙을 선정
  def representative(matches: Seq[RuleMatch]): Option[RuleMatch] =
    ordered(matches).headOption
}
