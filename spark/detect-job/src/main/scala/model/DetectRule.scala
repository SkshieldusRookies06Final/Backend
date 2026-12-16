package spark.detectmodel.detect.model

import java.time.Instant

final case class DetectRule(
    id: String,                            // 규칙 번호 — `R-` + 숫자 세 자리(예: `R-002`). 알림의 rule_id가 된다
    name: String,                          // 사람이 알아보기 위한 규칙 이름(대조에는 쓰지 않는다)
    engine: String,                        // 어느 방식으로 대조할지 — 지금은 `simple` · `threshold` 둘뿐
    sourceTypes: Vector[String],           // 이 규칙이 볼 로그 소스 목록 — 여기 없는 소스의 이벤트는 대조 전에 걸러진다
    condition: DetectRule.Condition,       // 대조 조건 — 문자열 JSON을 해석해 둔 값(지금은 equal 한 줄)
    onMissing: String,                     // 조건의 필드가 이벤트에 없을 때 어떻게 할지 — 지금은 `skip`(걸리지 않은 것으로 본다)
    priority: String,                      // 위험 등급 — P1 · P2 · P3. 알림의 우선순위와 대표 규칙 정렬에 쓰인다
    groupBy: String,                       // 그룹 키로 삼을 이벤트 필드 이름 — 같은 값끼리 묶어 볼 때 쓴다
    description: Option[String],           // 설명 — 비어 있을 수 있어 Option(없으면 None)
    updatedAt: Option[Instant]             // DB에서 마지막으로 고친 시각 — 서명에 들어가 수정 여부를 잡아낸다
) extends Serializable {

  /** `source_types` 필터 — 이 규칙이 보는 로그 소스의 이벤트인가. 대조 비용을 아끼려고 조건보다 먼저 본다. */
  def seesSourceType(sourceType: String): Boolean = sourceTypes.contains(sourceType)
}

object DetectRule {

  val IdPattern = "^R-[0-9]{3}$"

  val AllowedEngines: Set[String]     = Set("simple", "threshold")              // 지금 엔진이 아는 대조 방식
  val AllowedPriorities: Set[String]  = Set("P1", "P2", "P3")                   // 허용 위험 등급(낮은 숫자가 더 위험)
  val AllowedOnMissing: Set[String]   = Set("skip")                             // 필드 없음 처리는 `skip`만 허용(`error`는 보류)
  val AllowedSourceTypes: Set[String] = Set("cloudtrail", "aws_waf", "web")     // 규칙이 볼 수 있는 로그 소스

  val T001Operators: Set[String] = Set("equal")

  final case class ConditionLine(field: String, op: String, value: String) extends Serializable

  final case class Condition(lines: Vector[ConditionLine]) extends Serializable {
    def single: ConditionLine = lines.head   // T-001은 한 줄짜리만 통과하므로 첫 줄이 곧 조건 전체
  }

  final case class RejectedRule(id: String, reasons: Vector[String]) extends Serializable
}
