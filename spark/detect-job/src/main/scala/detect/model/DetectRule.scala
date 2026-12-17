package detect.model

import java.time.Instant

/** 탐지룰의 기본 형태
 * @param id
 * @param name
 * @param engine
 * @param sourceTypes
 * @param condition
 * @param onMissing ---------------------- 조건의 필드가 점검해야하는 조건에 없을 때 어떻게 할지 — 지금은 `skip`(걸리지 않은 것으로 본다)
 * @param priority ----------------------- 위험 등급 — P1 · P2 · P3. 알림의 우선순위와 대표 규칙 정렬에 쓰인다
 * @param groupBy ------------------------ 그룹 키로 삼을 이벤트 필드 이름 — 같은 값끼리 묶어 볼 때 쓴다
 * @param description -------------------- 설명 — 비어 있을 수 있어 Option(없으면 None)
 * @param updatedAt ---------------------- DB에서 마지막으로 고친 시각 — 서명에 들어가 수정 여부를 잡아낸다
 */
final case class DetectRule(
    id: String,                            // 규칙 번호 — `R-` + 숫자 세 자리(예: `R-002`). 알림의 rule_id가 된다
    name: String,                          // 사람이 알아보기 위한 규칙 이름(대조에는 쓰지 않는다)
    engine: String,                        // 어느 방식으로 대조할지 — 지금은 `simple` · `threshold` 둘뿐
    sourceTypes: Vector[String],           // 이 규칙이 볼 로그 소스 목록 — 여기 없는 소스의 이벤트는 대조 전에 걸러진다
    condition: DetectRule.Condition,       // 대조 조건 — 문자열 JSON을 해석해 둔 값(여러 줄이면 전부 AND)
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

  /** 조건 한 줄이 원본 `raw` 안쪽을 볼 때 쓰는 머리말. `raw.requestParameters.policyArn`처럼 적는다. */
  val RawField: String  = "raw"
  val RawPrefix: String = "raw."

  /**
   * 조건 한 줄의 연산자. 이름(`name`)이 조건 JSON의 `op` 값이다(G-06 「조건과 그룹 키」 · ADR).
   *
   * - 값 하나용: `equal` · `in` · `contains` (나머지 둘은 보류)
   * - 목록 값용: `prefix`
   * - `raw` 권한 항목 검사: `ip_permission`
   */
  sealed trait Operator extends Serializable { def name: String }

  object Operator {
    /** 값 전체가 같다(부분 문자열 아님). 숫자는 `22.0` → `"22"`로 맞춰 둔다. */
    final case class Equal(value: String) extends Operator { val name = "equal" }

    /** 값이 목록 가운데 하나와 같다. 같은 필드의 "여럿 가운데 하나"를 한 줄로 적는다. */
    final case class In(values: Vector[String]) extends Operator { val name = "in" }

    /** 문자열 값 안에 적은 글자가 들어 있다. */
    final case class Contains(value: String) extends Operator { val name = "contains" }

    /** 목록 값 가운데 하나라도 적은 앞부분으로 시작한다(`rule_labels`). */
    final case class Prefix(value: String) extends Operator { val name = "prefix" }

    /**
     * `raw`의 보안 그룹 권한 항목을 **항목 하나씩** 본다. 한 항목 안에 `cidrs`의 대역이 있고, 그 항목이
     * ① TCP · UDP 포트 범위가 `ports`와 겹치거나 ② 모든 프로토콜(`-1`)이면 일치다(R-001 — G-16의 `detect_r001_ports`).
     */
    final case class IpPermission(cidrs: Vector[String], ports: Vector[Int]) extends Operator { val name = "ip_permission" }

    val Names: Vector[String] = Vector("equal", "in", "contains", "prefix", "ip_permission")
  }

  /**
   * 조건이 보는 곳. 정규화 필드면 `rawPath`가 비고, 원본 `raw` 안쪽이면 그 경로 조각이 담긴다.
   * `text`는 규칙에 적힌 그대로다(오류 문구 · DLQ 사유에 쓴다).
   */
  final case class FieldRef(text: String, rawPath: Vector[String]) extends Serializable {
    def readsRaw: Boolean = rawPath.nonEmpty
  }

  final case class ConditionLine(field: FieldRef, operator: Operator) extends Serializable

  /** 조건 전체 — 줄이 여럿이면 **전부 맞아야** 일치다(OR · NOT은 없다). */
  final case class Condition(lines: Vector[ConditionLine]) extends Serializable {
    def readsRaw: Boolean = lines.exists(_.field.readsRaw)
  }

  final case class RejectedRule(id: String, reasons: Vector[String]) extends Serializable
}
