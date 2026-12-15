package spark.detectmodel.detect.model

import java.time.Instant

/**
 * 검증을 통과한 탐지 규칙 한 줄 — DB의 `detect_rules` 행 하나가 "쓸 수 있는 규칙"으로 바뀐 모습.
 *
 * G-01 `01_detect_rules.sql` 정본의 열 10칸을 그대로 옮겼다:
 * `id` · `name` · `engine` · `source_types` · `condition`(JSONB) · `on_missing` ·
 * `priority` · `group_by` · `description`(선택 · NULL 허용) · `updated_at`(timestamptz).
 *
 * 이 값은 Spark executor로 브로드캐스트되어 거기서 이벤트와 대조된다. 그래서 직렬화 가능해야 하고,
 * DB 커넥션 같은 비직렬화 객체를 담으면 안 된다(`Task not serializable` 방지).
 * 형식 검사는 이미 끝난 상태로 들어온다 — 못 쓸 행은 `DetectRule.RejectedRule`로 따로 빠진다.
 */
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

  val AllowedEngines: Set[String]     = Set("simple", "threshold")          // 지금 엔진이 아는 대조 방식
  val AllowedPriorities: Set[String]  = Set("P1", "P2", "P3")               // 허용 위험 등급(낮은 숫자가 더 위험)
  val AllowedOnMissing: Set[String]   = Set("skip")                         // 필드 없음 처리는 `skip`만 허용(`error`는 보류)
  val AllowedSourceTypes: Set[String] = Set("cloudtrail", "aws_waf", "web") // 규칙이 볼 수 있는 로그 소스

  /** T-001이 대조하는 연산자는 `equal` 하나다(`in` · `contains` · `prefix` · 항목 검사는 T-002). */
  val T001Operators: Set[String] = Set("equal")

  final case class ConditionLine(field: String, op: String, value: String) extends Serializable

  final case class Condition(lines: Vector[ConditionLine]) extends Serializable {
    def single: ConditionLine = lines.head
  }

  final case class RejectedRule(id: String, reasons: Vector[String]) extends Serializable

  def fromRow(row: RawRuleRow): Either[Vector[String], DetectRule] = DetectRuleParser.fromRow(row)
  def parseCondition(json: String): Either[String, Condition] = DetectRuleParser.parseCondition(json)
  def signatureOf(rows: Seq[RawRuleRow]): String = RuleHashing.signatureOf(rows)
  def sha256Hex(text: String): String = RuleHashing.sha256Hex(text)
  def detectionId(eventId: String, matchedRuleIds: Seq[String]): String =
    RuleHashing.detectionId(eventId, matchedRuleIds)
  def formatInstant(instant: Instant): String = RuleHashing.formatInstant(instant)
}
package spark.detectmodel.detect.model

import java.time.Instant

/**
 * 검증을 통과한 탐지 규칙 한 줄 — DB의 `detect_rules` 행 하나가 "쓸 수 있는 규칙"으로 바뀐 모습.
 *
 * 이 값은 Spark executor로 브로드캐스트되어 거기서 이벤트와 대조된다. 그래서 직렬화 가능해야 하고,
 * DB 커넥션 같은 비직렬화 객체를 담으면 안 된다(`Task not serializable` 방지).
 * 형식 검사는 이미 끝난 상태로 들어온다 — 못 쓸 행은 `DetectRule.RejectedRule`로 따로 빠진다.
 */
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

  def seesSourceType(sourceType: String): Boolean = sourceTypes.contains(sourceType)
}

object DetectRule {

  val IdPattern = "^R-[0-9]{3}$"

  val AllowedEngines: Set[String]     = Set("simple", "threshold")
  val AllowedPriorities: Set[String]  = Set("P1", "P2", "P3")
  val AllowedOnMissing: Set[String]   = Set("skip")
  val AllowedSourceTypes: Set[String] = Set("cloudtrail", "aws_waf", "web")

  /** T-001이 대조하는 연산자는 `equal` 하나다(`in` · `contains` · `prefix` · 항목 검사는 T-002). */
  val T001Operators: Set[String] = Set("equal")

  final case class ConditionLine(field: String, op: String, value: String) extends Serializable

  final case class Condition(lines: Vector[ConditionLine]) extends Serializable {
    def single: ConditionLine = lines.head
  }

  final case class RejectedRule(id: String, reasons: Vector[String]) extends Serializable

  def fromRow(row: RawRuleRow): Either[Vector[String], DetectRule] = DetectRuleParser.fromRow(row)
  def parseCondition(json: String): Either[String, Condition] = DetectRuleParser.parseCondition(json)
  def signatureOf(rows: Seq[RawRuleRow]): String = RuleHashing.signatureOf(rows)
  def sha256Hex(text: String): String = RuleHashing.sha256Hex(text)
  def detectionId(eventId: String, matchedRuleIds: Seq[String]): String =
    RuleHashing.detectionId(eventId, matchedRuleIds)
  def formatInstant(instant: Instant): String = RuleHashing.formatInstant(instant)
}
