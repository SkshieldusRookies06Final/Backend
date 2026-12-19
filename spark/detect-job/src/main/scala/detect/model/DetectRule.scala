package detect.model

import java.time.Instant

import com.google.re2j.Pattern


final case class DetectRule(
    id: String,                            // 규칙 번호 — `R-` + 숫자 세 자리(예: `R-002`). 알림의 rule_id가 된다
    engine: String,                        // 어느 방식으로 대조할지 — 지금은 `simple` · `threshold` 둘뿐
    sourceTypes: Vector[String],           // 이 규칙이 볼 로그 소스 목록 — 여기 없는 소스의 이벤트는 대조 전에 걸러진다
    condition: DetectRule.Condition,       // 대조 조건 — 문자열 JSON을 해석해 둔 값(all = 전부 맞아야 · any = 하나라도 맞으면)
    onMissing: String,                     // 조건의 필드가 이벤트에 없을 때 어떻게 할지 — 지금은 `skip`(걸리지 않은 것으로 본다)
    priority: String,                      // 위험 등급 — P1 · P2 · P3. 알림의 우선순위와 대표 규칙 정렬에 쓰인다
    groupBy: String,                       // 그룹 키로 삼을 이벤트 필드 이름 — 같은 값끼리 묶어 볼 때 쓴다
    updatedAt: Option[Instant]             // DB에서 마지막으로 고친 시각 — 서명에는 넣지 않는다(로그에서 반영 확인용)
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
   * - 값 하나용: `equal` · `in` · `contains` · `regex`
   * - 값 하나용 부정: `not_in` · `not_regex` — 값이 있을 때만 뒤집는다(필드 없음은 그대로 필드 없음)
   * - 목록 값용: `prefix`
   * - `raw` 권한 항목 검사: `ip_permission`
   */
  sealed trait Operator extends Serializable { def name: String }

  object Operator {
    final case class Equal(value: String) extends Operator { val name = "equal" }               // Equl => 값이 동일한지 체크한다.
    final case class In(values: Vector[String]) extends Operator { val name = "in" }            // In   => 값이 목록 가운데 하나와 같다

    /** 문자열 값 안에 적은 글자가 들어 있다. */
    final case class Contains(value: String) extends Operator { val name = "contains" }

    /** 값이 목록 가운데 어느 것과도 같지 않다. `not_equal`은 두지 않는다 — 목록 하나짜리 `not_in`으로 적는다. */
    final case class NotIn(values: Vector[String]) extends Operator { val name = "not_in" }

    /**
     * 문자열 값 안에 정규식과 맞는 구간이 하나라도 있다(부분 매칭 — `find`).
     * 엔진은 RE2/J다. 입력 길이에 선형 시간이라 공격자가 고른 값(`url_query` · `http_headers`)으로 탐지를 멈출 수 없다.
     * 대신 앞뒤 살피기(`(?=…)` · `(?<=…)`)와 역참조(`\1`)는 쓸 수 없다 — 쓰면 규칙을 읽을 때 틀린 행으로 빠진다.
     * 패턴은 규칙을 읽을 때 한 번 검사하고, executor에서는 처음 쓸 때 한 번 컴파일해 둔다(브로드캐스트에는 문자열만 실린다).
     */
    final case class Regex(pattern: String) extends Operator {
      val name = "regex"
      @transient private lazy val compiled: Pattern = Pattern.compile(pattern)
      def finds(text: String): Boolean = compiled.matcher(text).find()
    }

    /** 문자열 값 안에 정규식과 맞는 구간이 하나도 없다 — `regex`를 뒤집은 것. */
    final case class NotRegex(pattern: String) extends Operator {
      val name = "not_regex"
      @transient private lazy val compiled: Pattern = Pattern.compile(pattern)
      def finds(text: String): Boolean = compiled.matcher(text).find()
    }

    /** 목록 값 가운데 하나라도 적은 앞부분으로 시작한다(`rule_labels`). */
    final case class Prefix(value: String) extends Operator { val name = "prefix" }

    /**
     * `raw`의 보안 그룹 권한 항목을 **항목 하나씩** 본다. 한 항목 안에 `cidrs`의 대역이 있고, 그 항목이
     * ① TCP · UDP 포트 범위가 `ports`와 겹치거나 ② 모든 프로토콜(`-1`)이면 일치다(R-001 — G-16의 `detect_r001_ports`).
     */
    final case class IpPermission(cidrs: Vector[String], ports: Vector[Int]) extends Operator { val name = "ip_permission" }

    val Names: Vector[String] = Vector("equal", "in", "contains", "regex", "not_in", "not_regex", "prefix", "ip_permission")
  }

  /**
   * 조건이 보는 곳. 정규화 필드면 `rawPath`가 비고, 원본 `raw` 안쪽이면 그 경로 조각이 담긴다.
   * `text`는 규칙에 적힌 그대로다(오류 문구 · DLQ 사유에 쓴다).
   */
  final case class FieldRef(text: String, rawPath: Vector[String]) extends Serializable {
    def readsRaw: Boolean = rawPath.nonEmpty
  }

  /** 조건의 칸 하나 — 조건 줄이거나, `all` 안에 넣은 `any` 블록이다. */
  sealed trait Term extends Serializable

  final case class ConditionLine(field: FieldRef, operator: Operator) extends Term

  /** `all` 안의 `{"any": [줄, ...]}` — 줄 가운데 하나라도 맞으면 맞음. 안에는 조건 줄만 둔다(중첩은 한 단계). */
  final case class AnyOf(lines: Vector[ConditionLine]) extends Term

  /** 칸들을 묶는 방법 — `all`(전부 맞아야) · `any`(하나라도 맞으면). */
  sealed trait Combinator extends Serializable { def key: String }
  object Combinator {
    case object MatchAll extends Combinator { val key = "all" }
    case object MatchAny extends Combinator { val key = "any" }
  }

  /**
   * 조건 전체. 최상위가 `all`이면 칸은 조건 줄 또는 `any` 블록이고, 최상위가 `any`면 칸은 조건 줄뿐이다.
   * `lines`는 블록 안까지 펼친 조건 줄 전부다(`raw`를 보는지 · 테스트에서 줄을 볼 때 쓴다).
   */
  final case class Condition(combinator: Combinator, terms: Vector[Term]) extends Serializable {
    def lines: Vector[ConditionLine] = terms.flatMap {
      case line: ConditionLine => Vector(line)
      case AnyOf(inner)        => inner
    }
    def readsRaw: Boolean = lines.exists(_.field.readsRaw)
  }

  final case class RejectedRule(id: String, reasons: Vector[String]) extends Serializable
}
