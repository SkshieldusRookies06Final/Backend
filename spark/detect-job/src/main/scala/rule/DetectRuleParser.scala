package spark.detectmodel.detect.rule

import com.fasterxml.jackson.databind.{JsonNode, ObjectMapper}

import spark.detectmodel.detect.model.{DetectRule, RawRuleRow}
import spark.detectmodel.detect.model.DetectRule._


private[detect] object DetectRuleParser {

  private object Holder {
    val mapper: ObjectMapper = new ObjectMapper()
  }

  private def mapper: ObjectMapper = Holder.mapper

  /**
   * DB에서 읽은 날것 한 행을 규칙으로 바꾼다.
   *
   * 틀린 점이 하나라도 있으면 `Left(이유들)`이고, 그 행은 형식 틀린 규칙 행으로 빠진다
   * (G-06a 「형식이 틀린 규칙 행은 그 규칙만 빼고 진행한다」).
   * 이유를 하나만 돌려주지 않고 모아 돌려주는 이유는, 사용자가 행을 한 번에 다 고칠 수 있게 하려는 것이다.
   */
  def fromRow(row: RawRuleRow): Either[Vector[String], DetectRule] = {
    val problems = Vector.newBuilder[String]

    // 규칙 번호가 `R-` + 숫자 세 자리 형식인가 — 다른 코드 · 알림이 이 번호로 규칙을 가리키므로 형식을 강제한다
    if (row.id == null || !row.id.matches(IdPattern))
      problems += s"id '${nullToText(row.id)}' 가 'R-' + 숫자 세 자리 형식이 아니다"

    // 대조 방식이 지금 엔진이 아는 값인가 — 모르는 방식으로 규칙을 만들면 대조할 방법이 없다
    if (!AllowedEngines.contains(row.engine))
      problems += s"engine '${nullToText(row.engine)}' 은 ${AllowedEngines.toVector.sorted.mkString(" · ")} 가운데 하나여야 한다"

    // 볼 로그 소스가 있어야 규칙이 의미를 가진다. 또한 모르는 소스 이름은 오타일 가능성이 커서 받지 않는다
    if (row.sourceTypes.isEmpty)
      problems += "source_types 가 비었다(로그 소스 하나 이상이어야 한다)"
    else {
      val unknown = row.sourceTypes.filterNot(AllowedSourceTypes.contains)
      if (unknown.nonEmpty)
        problems += s"source_types 에 허용 값이 아닌 로그 소스가 있다: ${unknown.mkString(", ")}"
    }

    // 위험 등급이 P1 · P2 · P3 중 하나여야 정렬 · 우선순위 판단이 성립한다
    if (!AllowedPriorities.contains(row.priority))
      problems += s"priority '${nullToText(row.priority)}' 은 P1 · P2 · P3 가운데 하나여야 한다"

    // 필드 없음 처리는 비워 두어도 `skip`으로 본다(기본값을 정해 두면 규칙 작성이 간단해진다). `error`는 아직 보류
    val onMissing = row.onMissing.getOrElse("skip") // 비워 두어도 skip
    if (!AllowedOnMissing.contains(onMissing))
      problems += s"on_missing '$onMissing' 은 'skip' 만 지원한다('error'는 보류)"

    // 그룹 키로 쓸 필드가 비면 알림의 group을 채울 수 없다
    if (row.groupBy == null || row.groupBy.trim.isEmpty)
      problems += "group_by(그룹 키 필드)가 비었다"

    // 조건은 따로 파싱해 본다 — 파싱이 실패하면 그 이유를 검증 목록에 합쳐 한 번에 돌려준다
    val condition: Either[String, Condition] = parseCondition(row.conditionText) match {
      case Left(reason)    => problems += reason; Left(reason)
      case ok @ Right(_)   => ok
    }

    val found = problems.result()
    (found.isEmpty, condition) match {
      // 검증도 통과하고 조건도 해석됐을 때만 규칙이 된다. 이름만 비어 있으면 빈 문자열로 채운다(NULL 방지)
      case (true, Right(cond)) =>
        Right(
          DetectRule(
            id = row.id,
            name = Option(row.name).getOrElse(""),
            engine = row.engine,
            sourceTypes = row.sourceTypes,
            condition = cond,
            onMissing = onMissing,
            priority = row.priority,
            groupBy = row.groupBy,
            description = row.description, // NULL 이면 None
            updatedAt = row.updatedAt
          )
        )
      // 하나라도 걸리면 이 행은 뺀다(조건 파싱 실패만 있어도 이유 목록에 이미 들어가 있다)
      case _ => Left(found)
    }
  }

  // ---------------------------------------------------------------------------
  // condition JSON 파싱 — 모양은 { "all": [ { "field": ..., "op": ..., "value": ... } ] }
  // (모양의 정본: 손인선님_협의답변 부록 A. 키 이름은 T-002가 넓히며 확정한다)
  // ---------------------------------------------------------------------------

  /**
   * 조건 JSON 문자열을 `Condition`으로 바꾼다. 읽히지 않거나 모양이 다르면 `Left(이유)`.
   *
   * 지금은 `{"all": [ 한 줄 ]}`만 받는다 — 여러 줄 AND · 중첩 경로 · `equal` 외 연산자는 T-002의 몫이라
   * 여기서 미리 받아 두지 않는다(받아 두면 T-002에서 같은 판단을 두 번 하게 된다).
   */
  def parseCondition(json: String): Either[String, Condition] = {
    // 빈 값은 JSON으로 읽기도 전에 걸러 낸다(사용자에게 "비었다"고 알려 주는 편이 더 분명하다)
    if (json == null || json.trim.isEmpty) return Left("condition 이 비었다")

    // JSON으로 읽힌다? 깨진 JSON이면 배치를 멈추지 않고 이 행만 뺀다
    val root: JsonNode =
      try mapper.readTree(json)
      catch { case e: Exception => return Left(s"condition 이 JSON으로 읽히지 않는다: ${e.getMessage}") }

    // 최상위는 객체여야 한다 — 배열 · 숫자 같은 값은 조건이 될 수 없다
    if (root == null || !root.isObject) return Left("condition 은 JSON 객체여야 한다")

    // 모르는 키를 조용히 무시하지 않고 알려 준다 — 오타로 쓴 조건이 "아무 규칙도 안 걸림"으로 조용히 바뀌면 위험하다
    val keys = {
      val it     = root.fieldNames()
      val buffer = Vector.newBuilder[String]
      while (it.hasNext) buffer += it.next()
      buffer.result()
    }
    keys.find(_ != "all") match {
      case Some(extra) => return Left(s"condition 에 모르는 키 '$extra' 가 있다(지금은 'all' 하나만 쓴다)")
      case None        => ()
    }

    val all = root.get("all")
    if (all == null || !all.isArray) return Left("condition 에 'all' 배열이 없다")

    // 줄을 하나씩 읽으며, 첫 번째 틀린 줄에서 멈추고 그 위치(몇 번째 줄)를 함께 알려 준다
    val lines = Vector.newBuilder[ConditionLine]
    val it    = all.elements()
    var count = 0
    while (it.hasNext) {
      count += 1
      val node = it.next()
      if (!node.isObject) return Left(s"'all'의 ${count}번째 줄이 JSON 객체가 아니다")
      parseLine(node, count) match {
        case Left(reason) => return Left(reason)
        case Right(line)  => lines += line
      }
    }

    // 빈 배열은 "아무것도 보지 않는 규칙"이 되어 늘 걸리지 않는다 — 실수이므로 받지 않는다
    if (count == 0) return Left("'all'이 비었다(조건 한 줄 이상이어야 한다)")
    // 두 줄 이상은 T-002의 몫 — 지금 받으면 평가할 방법이 없으므로 미리 막는다
    if (count > 1)
      return Left(s"'all'의 줄이 $count 개다 — 여러 줄(전부 AND)은 T-002가 맡는다. T-001은 한 줄만 받는다")

    Right(Condition(lines.result()))
  }

  /** 조건 한 줄(`field` · `op` · `value`)을 읽고 검사한다. `index`는 오류 문구에 "몇 번째 줄"을 적기 위한 것. */
  private def parseLine(node: JsonNode, index: Int): Either[String, ConditionLine] = {
    val field = node.get("field")
    val op    = node.get("op")
    val value = node.get("value")

    // 필드 이름은 비어 있지 않은 문자열이어야 한다 — 이벤트에서 값을 꺼낼 열쇠이기 때문
    if (field == null || !field.isTextual || field.asText().trim.isEmpty)
      return Left(s"'all'의 ${index}번째 줄에 field(문자열)가 없다")

    // 연산자도 문자열로 있어야 한다
    if (op == null || !op.isTextual)
      return Left(s"'all'의 ${index}번째 줄에 op(문자열)가 없다")

    // 지금 대조할 수 있는 연산자만 통과시킨다(나머지는 T-002)
    val opText = op.asText()
    if (!T001Operators.contains(opText))
      return Left(
        s"'all'의 ${index}번째 줄의 op '$opText' 는 T-001이 대조하지 않는다" +
          s"(T-001은 ${T001Operators.toVector.sorted.mkString(" · ")} 만 — 나머지는 T-002)"
      )

    // 견줄 값은 스칼라(문자열 · 숫자 · 참거짓)여야 한다 — 객체 · 배열은 "값 하나와 견주기"가 성립하지 않는다
    if (value == null || !value.isValueNode || value.isNull)
      return Left(s"'all'의 ${index}번째 줄의 value 가 스칼라 값(문자열 · 숫자 · 참거짓)이 아니다")

    // 점이 들어간 필드 이름(`a.b`)은 원본 raw 안쪽을 보겠다는 뜻 — 그 경로 해석은 T-002가 맡는다
    val fieldText = field.asText().trim()
    if (fieldText.contains("."))
      return Left(
        s"'all'의 ${index}번째 줄의 field '$fieldText' 는 중첩 경로다 — " +
          "원본 raw 안쪽 경로는 T-002가 맡는다"
      )

    Right(ConditionLine(field = fieldText, op = opText, value = scalarText(value)))
  }

  /** `equal`은 값 전체를 문자열로 견준다(부분 문자열이 아니다). 그래서 숫자도 표기를 통일해 문자열로 만든다. */
  private def scalarText(node: JsonNode): String =
    if (node.isTextual) node.asText()
    else if (node.isNumber) node.decimalValue().stripTrailingZeros().toPlainString  // 22.0 → "22" (이벤트 값 표기와 맞춘다)
    else node.asText() // true · false

  /** 오류 문구에 null을 그대로 넣으면 읽기 어려워서 글자 "null"로 바꿔 준다. */
  private def nullToText(value: String): String = if (value == null) "null" else value
}
