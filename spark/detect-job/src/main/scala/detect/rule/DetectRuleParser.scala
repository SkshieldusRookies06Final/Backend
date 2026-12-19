package detect.rule
import detect.model.{DetectRule, RawRuleRow}

import com.fasterxml.jackson.databind.{JsonNode, ObjectMapper}
import com.google.re2j.{Pattern, PatternSyntaxException}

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

    // 미지정(NULL · 빈 칸 · 공백)은 skip 이다(G06a-T-003 · ADR) — JDBC 말고 다른 원본에서 온 행도 같은 규칙을 따르게 여기서도 정리한다
    val onMissing = row.onMissing.map(_.trim).filter(_.nonEmpty).getOrElse("skip")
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
            engine = row.engine,
            sourceTypes = row.sourceTypes,
            condition = cond,
            onMissing = onMissing,
            priority = row.priority,
            groupBy = row.groupBy,
            updatedAt = row.updatedAt
          )
        )
      case _ => Left(found)
    }
  }

  /**
   * 조건 JSON 문자열을 `Condition`으로 바꾼다. 읽히지 않거나 모양이 다르면 `Left(이유)`.
   *
   * 모양: 최상위 키는 `all` · `any` 가운데 **하나**다.
   *  - `{"all": [칸, 칸, ...]}` — 전부 맞아야 일치다(AND). 칸은 조건 줄이거나 `{"any": [줄, ...]}` 블록이다
   *  - `{"any": [줄, 줄, ...]}` — 하나라도 맞으면 일치다(OR). 칸은 조건 줄뿐이다
   *  - 중첩은 한 단계다 — `all` 안의 `any` 블록까지. `any` 안에 `all` · `any`를 또 넣지 않는다
   * 줄 하나: `{"field": 필드, "op": 연산자, "value": 값}`
   *  - `equal` · `in` · `contains` · `regex` — 값 하나용. `in`의 값은 스칼라 목록, `regex`의 값은 정규식(RE2/J 문법)이다
   *  - `not_in` · `not_regex` — `in` · `regex`를 뒤집은 것. 값이 있을 때만 뒤집는다
   *  - `prefix` — 목록 값 필드용(`rule_labels`). 값은 앞부분 문자열이다
   *  - 필드가 `raw.`로 시작하면 원본 `raw`를 JSON으로 읽어 그 안쪽 경로를 본다. 이때 연산자는 `equal` · `ip_permission`만 쓴다
   *  - `ip_permission` — `raw` 권한 항목 검사. 값은 `{"cidrs": [대역...], "ports": [포트...]}`
   */
  private def parseCondition(json: String): Either[String, Condition] = {
    if (json == null || json.trim.isEmpty) return Left("condition 이 비었다")

    val root: JsonNode =
      try mapper.readTree(json)
      catch { case e: Exception => return Left(s"condition 이 JSON으로 읽히지 않는다: ${e.getMessage}") }

    if (root == null || !root.isObject) return Left("condition 은 JSON 객체여야 한다")

    val keys = fieldNames(root)
    val combinator: Combinator = keys match {
      case Vector("all") => Combinator.MatchAll
      case Vector("any") => Combinator.MatchAny
      case Vector()      => return Left("condition 에 'all' 또는 'any' 배열이 없다")
      case _             => return Left(s"condition 의 키는 'all' · 'any' 가운데 하나만 쓴다(지금: ${keys.mkString(" · ")})")
    }

    val items = root.get(combinator.key)
    if (!items.isArray) return Left(s"condition 의 '${combinator.key}' 가 배열이 아니다")
    if (items.size() == 0) return Left(s"'${combinator.key}'이 비었다(조건 한 줄 이상이어야 한다)")

    val terms = Vector.newBuilder[Term]
    var index = 0
    val it    = items.elements()
    while (it.hasNext) {
      index += 1
      val node  = it.next()
      val where = s"'${combinator.key}'의 ${index}번째 줄"
      if (!node.isObject) return Left(s"$where 이 JSON 객체가 아니다")

      val term: Either[String, Term] =
        if (isBlock(node)) combinator match {
          case Combinator.MatchAll if fieldNames(node) == Vector("any") => parseAnyBlock(node.get("any"), where)
          case Combinator.MatchAll => Left(s"""$where 는 블록이다 — all 안의 블록은 {"any": [...]} 하나만 쓴다(중첩은 한 단계)""")
          case Combinator.MatchAny => Left(s"$where 는 블록이다 — any 안에는 조건 줄만 넣는다(중첩은 한 단계)")
        }
        else parseLine(node, where)

      term match {
        case Left(reason) => return Left(reason)
        case Right(t)     => terms += t
      }
    }
    Right(Condition(combinator, terms.result()))
  }

  /** 줄이 아니라 묶음(`all` · `any` 키를 가진 객체)인가. */
  private def isBlock(node: JsonNode): Boolean = node.has("all") || node.has("any")

  /** `all` 안의 `{"any": [줄, ...]}` 블록 — 안에는 조건 줄만 있어야 한다. */
  private def parseAnyBlock(items: JsonNode, where: String): Either[String, Term] = {
    if (!items.isArray) return Left(s"$where 의 'any' 가 배열이 아니다")
    if (items.size() == 0) return Left(s"$where 의 'any'가 비었다(조건 한 줄 이상이어야 한다)")
    val lines = Vector.newBuilder[ConditionLine]
    var index = 0
    val it    = items.elements()
    while (it.hasNext) {
      index += 1
      val node  = it.next()
      val inner = s"$where · 'any'의 ${index}번째 줄"
      if (!node.isObject) return Left(s"$inner 이 JSON 객체가 아니다")
      if (isBlock(node)) return Left(s"$inner 는 블록이다 — any 블록 안에는 조건 줄만 넣는다(중첩은 한 단계)")
      parseLine(node, inner) match {
        case Left(reason) => return Left(reason)
        case Right(line)  => lines += line
      }
    }
    Right(AnyOf(lines.result()))
  }

  private val LineKeys = Set("field", "op", "value")

  /** 조건 한 줄(`field` · `op` · `value`)을 읽고 검사한다. `where`는 오류 문구에 "어디의 몇 번째 줄"을 적기 위한 것. */
  private def parseLine(node: JsonNode, where: String): Either[String, ConditionLine] = {

    fieldNames(node).find(k => !LineKeys.contains(k)) match {
      case Some(extra) => return Left(s"$where 에 모르는 키 '$extra' 가 있다(field · op · value 만 쓴다)")
      case None        => ()
    }

    val field = node.get("field")
    val op    = node.get("op")
    val value = node.get("value")

    if (field == null || !field.isTextual || field.asText().trim.isEmpty)
      return Left(s"$where 에 field(문자열)가 없다")
    if (op == null || !op.isTextual)
      return Left(s"$where 에 op(문자열)가 없다")

    val opText = op.asText()
    if (!Operator.Names.contains(opText))
      return Left(s"$where 의 op '$opText' 는 지원하지 않는다(${Operator.Names.mkString(" · ")} 가운데 하나)")

    val ref = parseField(field.asText().trim, where) match {
      case Left(reason) => return Left(reason)
      case Right(r)     => r
    }

    // raw 안쪽 경로는 equal · ip_permission 만 — 나머지를 raw 안에 거는 일은 정하지 않았다(G06a-T-002 제약)
    if (ref.readsRaw && opText != "equal" && opText != "ip_permission")
      return Left(s"$where 의 field '${ref.text}' 는 raw 안쪽 경로다 — raw 경로에는 equal · ip_permission 만 쓴다")
    if (!ref.readsRaw && opText == "ip_permission")
      return Left(s"$where 의 ip_permission 은 raw 안쪽 경로(예: raw.requestParameters)에만 쓴다")

    val operator: Either[String, Operator] = opText match {
      case "equal"         => scalar(value, where).map(Operator.Equal)
      case "in"            => scalarList(value, where, "in").map(Operator.In)
      case "contains"      => text(value, where).map(Operator.Contains)
      case "regex"         => regex(value, where).map(Operator.Regex)
      case "not_in"        => scalarList(value, where, "not_in").map(Operator.NotIn)
      case "not_regex"     => regex(value, where).map(Operator.NotRegex)
      case "prefix"        => text(value, where).map(Operator.Prefix)
      case "ip_permission" => ipPermission(value, where)
    }
    operator.map(ConditionLine(ref, _))
  }

  /**
   * 필드 이름을 읽는다. 정규화 필드는 한 단계다(점이 있으면 안 된다).
   * `raw.`로 시작하면 원본 안쪽 경로다 — 점으로 나눈 조각이 하나라도 비면 틀린 행이다.
   */
  private def parseField(name: String, where: String): Either[String, FieldRef] =
    if (name.startsWith(RawPrefix)) {
      val path = name.substring(RawPrefix.length).split("\\.", -1).toVector
      if (path.exists(_.trim.isEmpty)) Left(s"$where 의 field '$name' 에 빈 경로 조각이 있다")
      else Right(FieldRef(name, path))
    } else if (name.contains("."))
      Left(s"$where 의 field '$name' 는 중첩 경로다 — 정규화 필드는 한 단계이고, 안쪽 경로는 raw. 로만 적는다")
    else Right(FieldRef(name, Vector.empty))

  private def scalar(value: JsonNode, where: String): Either[String, String] =
    if (value == null || !value.isValueNode || value.isNull)
      Left(s"$where 의 value 가 스칼라 값(문자열 · 숫자 · 참거짓)이 아니다")
    else Right(scalarText(value))

  private def scalarList(value: JsonNode, where: String, op: String): Either[String, Vector[String]] = {
    if (value == null || !value.isArray || value.size() == 0)
      return Left(s"$where 의 $op 은 value 가 스칼라 값 목록(한 개 이상)이어야 한다")
    val out = Vector.newBuilder[String]
    val it  = value.elements()
    while (it.hasNext) {
      val item = it.next()
      if (!item.isValueNode || item.isNull) return Left(s"$where 의 $op 목록에 스칼라가 아닌 값이 있다")
      out += scalarText(item)
    }
    Right(out.result())
  }

  private def text(value: JsonNode, where: String): Either[String, String] =
    if (value == null || !value.isTextual || value.asText().isEmpty)
      Left(s"$where 의 value 가 빈 문자열이 아닌 문자열이어야 한다")
    else Right(value.asText())

  /**
   * 정규식 값 — 빈 문자열이 아니고 RE2/J로 컴파일되어야 한다. 틀리면 실행 중에 터지지 않게 여기서 그 규칙만 뺀다.
   * RE2/J는 앞뒤 살피기(`(?=…)` · `(?<=…)`)와 역참조(`\1`)를 받지 않는다 — 쓰면 이 오류로 빠진다.
   */
  private def regex(value: JsonNode, where: String): Either[String, String] =
    text(value, where).flatMap { pattern =>
      try { Pattern.compile(pattern); Right(pattern) }
      catch {
        case e: PatternSyntaxException =>
          Left(s"$where 의 정규식이 틀렸다(RE2/J 문법 — 앞뒤 살피기 · 역참조는 쓸 수 없다): ${e.getDescription} — ${e.getPattern}")
      }
    }

  private val IpPermissionKeys = Set("cidrs", "ports")

  /** `{"cidrs": ["0.0.0.0/0", "::/0"], "ports": [22, 3389, ...]}` — 둘 다 한 개 이상이어야 한다. */
  private def ipPermission(value: JsonNode, where: String): Either[String, Operator] = {
    if (value == null || !value.isObject)
      return Left(s"""$where 의 ip_permission 은 value 가 {"cidrs": [...], "ports": [...]} 객체여야 한다""")
    fieldNames(value).find(k => !IpPermissionKeys.contains(k)) match {
      case Some(extra) => return Left(s"$where 의 ip_permission value 에 모르는 키 '$extra' 가 있다(cidrs · ports 만 쓴다)")
      case None        => ()
    }

    val cidrs = value.get("cidrs")
    if (cidrs == null || !cidrs.isArray || cidrs.size() == 0)
      return Left(s"$where 의 ip_permission 은 cidrs 가 대역 문자열 목록(한 개 이상)이어야 한다")
    val cidrOut = Vector.newBuilder[String]
    val ci      = cidrs.elements()
    while (ci.hasNext) {
      val c = ci.next()
      if (!c.isTextual || c.asText().trim.isEmpty) return Left(s"$where 의 ip_permission cidrs 에 문자열이 아닌 값이 있다")
      cidrOut += c.asText().trim
    }

    val ports = value.get("ports")
    if (ports == null || !ports.isArray || ports.size() == 0)
      return Left(s"$where 의 ip_permission 은 ports 가 포트 번호 목록(한 개 이상)이어야 한다")
    val portOut = Vector.newBuilder[Int]
    val pi      = ports.elements()
    while (pi.hasNext) {
      val p = pi.next()
      if (!p.isIntegralNumber || !p.canConvertToInt || p.asInt() < 0 || p.asInt() > 65535)
        return Left(s"$where 의 ip_permission ports 에 0~65535 정수가 아닌 값이 있다: $p")
      portOut += p.asInt()
    }
    Right(Operator.IpPermission(cidrOut.result(), portOut.result().distinct.sorted))
  }

  private def fieldNames(node: JsonNode): Vector[String] = {
    val it  = node.fieldNames()
    val out = Vector.newBuilder[String]
    while (it.hasNext) out += it.next()
    out.result()
  }

  /** 스칼라를 문자열로 — 이벤트 쪽(`ConditionEvaluator.scalarText`)과 같은 규칙이어야 equal · in 이 맞는다. */
  private[detect] def scalarText(node: JsonNode): String =
    if (node.isTextual) node.asText()
    else if (node.isNumber) node.decimalValue().stripTrailingZeros().toPlainString  // 22.0 → "22" (이벤트 값 표기와 맞춘다)
    else node.asText() // true · false

  /** 오류 문구에 null을 그대로 넣으면 읽기 어려워서 글자 "null"로 바꿔 준다. */
  private def nullToText(value: String): String = if (value == null) "null" else value
}
