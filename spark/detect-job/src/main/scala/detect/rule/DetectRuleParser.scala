package detect.rule
import detect.model.{DetectRule, RawRuleRow}

import com.fasterxml.jackson.databind.{JsonNode, ObjectMapper}

import detect.model.DetectRule._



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

    if (row.id == null || !row.id.matches(IdPattern))
      problems += s"id '${nullToText(row.id)}' 가 'R-' + 숫자 세 자리 형식이 아니다"

    if (!AllowedEngines.contains(row.engine))
      problems += s"engine '${nullToText(row.engine)}' 은 ${AllowedEngines.toVector.sorted.mkString(" · ")} 가운데 하나여야 한다"

    if (row.sourceTypes.isEmpty)
      problems += "source_types 가 비었다(로그 소스 하나 이상이어야 한다)"
    else {
      val unknown = row.sourceTypes.filterNot(AllowedSourceTypes.contains)
      if (unknown.nonEmpty)
        problems += s"source_types 에 허용 값이 아닌 로그 소스가 있다: ${unknown.mkString(", ")}"
    }


    if (!AllowedPriorities.contains(row.priority))
      problems += s"priority '${nullToText(row.priority)}' 은 P1 · P2 · P3 가운데 하나여야 한다"

    val onMissing = row.onMissing.getOrElse("skip")
    if (!AllowedOnMissing.contains(onMissing))
      problems += s"on_missing '$onMissing' 은 'skip' 만 지원한다('error'는 보류)"

    if (row.groupBy == null || row.groupBy.trim.isEmpty)
      problems += "group_by(그룹 키 필드)가 비었다"

    val condition: Either[String, Condition] = parseCondition(row.conditionText) match {
      case Left(reason)    => problems += reason; Left(reason)
      case ok @ Right(_)   => ok
    }

    val found = problems.result()
    (found.isEmpty, condition) match {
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
            description = row.description,
            updatedAt = row.updatedAt
          )
        )
      case _ => Left(found)
    }
  }

  /**
   * 조건 JSON 문자열을 `Condition`으로 바꾼다. 읽히지 않거나 모양이 다르면 `Left(이유)`.
   *
   * 지금은 `{"all": [ 한 줄 ]}`만 받는다 — 여러 줄 AND · 중첩 경로 · `equal` 외 연산자는 T-002의 몫이라
   * 여기서 미리 받아 두지 않는다(받아 두면 T-002에서 같은 판단을 두 번 하게 된다).
   */
  private def parseCondition(json: String): Either[String, Condition] = {
    if (json == null || json.trim.isEmpty) return Left("condition 이 비었다")

    val root: JsonNode =
      try mapper.readTree(json)
      catch { case e: Exception => return Left(s"condition 이 JSON으로 읽히지 않는다: ${e.getMessage}") }

    if (root == null || !root.isObject) return Left("condition 은 JSON 객체여야 한다")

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

    if (count == 0) return Left("'all'이 비었다(조건 한 줄 이상이어야 한다)")
    if (count > 1)
      return Left(s"'all'의 줄이 $count 개다 — 여러 줄(전부 AND)은 T-002가 맡는다. T-001은 한 줄만 받는다")

    Right(Condition(lines.result()))
  }

  /** 조건 한 줄(`field` · `op` · `value`)을 읽고 검사한다. `index`는 오류 문구에 "몇 번째 줄"을 적기 위한 것. */
  private def parseLine(node: JsonNode, index: Int): Either[String, ConditionLine] = {
    val field = node.get("field")
    val op    = node.get("op")
    val value = node.get("value")

    if (field == null || !field.isTextual || field.asText().trim.isEmpty)
      return Left(s"'all'의 ${index}번째 줄에 field(문자열)가 없다")

    if (op == null || !op.isTextual)
      return Left(s"'all'의 ${index}번째 줄에 op(문자열)가 없다")

    val opText = op.asText()
    if (!T001Operators.contains(opText))
      return Left(
        s"'all'의 ${index}번째 줄의 op '$opText' 는 T-001이 대조하지 않는다" +
          s"(T-001은 ${T001Operators.toVector.sorted.mkString(" · ")} 만 — 나머지는 T-002)"
      )

    if (value == null || !value.isValueNode || value.isNull)
      return Left(s"'all'의 ${index}번째 줄의 value 가 스칼라 값(문자열 · 숫자 · 참거짓)이 아니다")

    val fieldText = field.asText().trim()
    if (fieldText.contains("."))
      return Left(
        s"'all'의 ${index}번째 줄의 field '$fieldText' 는 중첩 경로다 — " +
          "원본 raw 안쪽 경로는 T-002가 맡는다"
      )

    Right(ConditionLine(field = fieldText, op = opText, value = scalarText(value)))
  }

  private def scalarText(node: JsonNode): String =
    if (node.isTextual) node.asText()
    else if (node.isNumber) node.decimalValue().stripTrailingZeros().toPlainString  // 22.0 → "22" (이벤트 값 표기와 맞춘다)
    else node.asText() // true · false

  /** 오류 문구에 null을 그대로 넣으면 읽기 어려워서 글자 "null"로 바꿔 준다. */
  private def nullToText(value: String): String = if (value == null) "null" else value
}
