package detect.matcher

import detect.model.DetectRule
import detect.model.DetectRule.{AnyOf, Combinator, ConditionLine, FieldRef, Operator, Term}

import java.util.Locale

import com.fasterxml.jackson.databind.{JsonNode, ObjectMapper}

/**
 * 조건 평가기 — (규칙 하나 × 이벤트 하나)가 맞는지 판정한다(G06a-T-002).
 *
 * - `all`: **전부 맞아야** 일치다. 칸은 적힌 차례로 보고, 맞지 않는 칸을 만나면 거기서 멈춘다.
 *   그래서 싼 줄(`event_name` 같은)을 앞에, `raw`를 보는 줄을 뒤에 적으면 `raw`를 읽는 일이 줄어든다.
 * - `any`: **하나라도 맞으면** 일치다. 맞는 줄을 만나면 거기서 멈춘다. 못 만나면 끝까지 보고 이 차례로 정한다 —
 *   평가 오류가 있었으면 오류 → 안 맞는 줄이 있었으면 안 맞음 → 전부 필드 없음이면 필드 없음.
 *   오류가 나도 멈추지 않는 이유: 한 필드의 타입이 틀렸다고 다른 필드에서 잡힌 공격을 놓치면 안 된다(줄 차례와 상관없이 같은 답).
 * - `not_in` · `not_regex`: 값이 있을 때만 뒤집는다. 필드 없음 · 평가 오류는 그대로 둔다
 *   (필드 없음을 뒤집으면 그 필드가 없는 정상 이벤트가 전부 울린다).
 * - 판정은 넷이다. 맞음 · 안 맞음 · 필드 없음(`on_missing` — T-003) · 평가 오류(`RULE_ERROR` DLQ — T-004).
 *   - 필드 없음: 필드가 이벤트에 없거나 값이 JSON `null`이다. `raw` 안쪽 경로가 중간에 끊긴 것도 필드 없음이다.
 *   - 평가 오류: 필드는 있는데 연산자에 맞지 않는 타입이다. 조건이 `raw`를 보는데 `raw`가 JSON으로 읽히지 않는 것도 오류다
 *     (필드 없음이 아니므로 `on_missing`으로 건너뛰지 않는다).
 * - 순수 함수다. 규칙과 이벤트만 보고, 시각 · 난수 · 바깥 상태를 쓰지 않는다(Spark가 다시 돌려도 같은 답).
 * - 모든 규칙에 대어 보는 루프와 걸린 규칙 모으기는 `MinimalMatcher`(T-001)가 한다. 여기는 한 쌍만 본다.
 */
private[detect] object ConditionEvaluator {

  sealed trait Verdict extends Serializable
  object Verdict {
    case object Matched                          extends Verdict
    case object NotMatched                       extends Verdict
    final case class Missing(field: String)      extends Verdict // 조건이 보는 필드가 없다 → on_missing
    final case class Failed(reason: String)      extends Verdict // 평가 오류 → RULE_ERROR
  }

  private object Holder { val mapper: ObjectMapper = new ObjectMapper() }
  private def mapper: ObjectMapper = Holder.mapper

  /**
   * 이벤트 하나를 규칙 여럿이 같이 볼 때 쓰는 창. `raw`는 그것을 보는 규칙이 처음 물을 때 **한 번만** 읽어 둔다
   * (G-06 「원본 `raw`를 보는 조건」 — 조건이 `raw`를 보는 규칙에서만 파싱한다).
   */
  final class EventView(val event: JsonNode) {
    lazy val raw: RawState = {
      val node = event.get(DetectRule.RawField)
      if (node == null || node.isNull) RawState.Absent
      else if (!node.isTextual) RawState.Broken("raw 가 문자열이 아니다")
      else
        try {
          val parsed = mapper.readTree(node.asText())
          if (parsed == null || !parsed.isObject) RawState.Broken("raw 가 JSON 객체가 아니다")
          else RawState.Parsed(parsed)
        } catch { case e: Exception => RawState.Broken(s"raw 가 JSON으로 읽히지 않는다: ${firstLine(e.getMessage)}") }
    }
  }

  sealed trait RawState
  object RawState {
    case object Absent                         extends RawState
    final case class Broken(reason: String)    extends RawState
    final case class Parsed(node: JsonNode)    extends RawState
  }

  /** 규칙 하나 판정 — 최상위 묶는 방법(`all` · `any`)대로 칸을 본다. */
  def evaluate(rule: DetectRule, view: EventView): Verdict = rule.condition.combinator match {
    case Combinator.MatchAll => allOf(rule.condition.terms, view)
    case Combinator.MatchAny => anyOf(rule.condition.terms, view)
  }

  /** `all` — 칸을 차례로 보고, 맞지 않는 첫 칸의 판정을 돌려준다. 다 맞으면 맞음. */
  private def allOf(terms: Vector[Term], view: EventView): Verdict = {
    val it = terms.iterator
    while (it.hasNext) {
      evaluateTerm(it.next(), view) match {
        case Verdict.Matched => ()
        case other           => return other
      }
    }
    Verdict.Matched
  }

  /** `any` — 맞는 칸이 있으면 맞음. 없으면 오류 → 안 맞음 → 필드 없음 차례로 하나를 돌려준다. */
  private def anyOf(terms: Vector[Term], view: EventView): Verdict = {
    var failed: Option[Verdict.Failed]   = None
    var notMatched                       = false
    var missing: Option[Verdict.Missing] = None
    val it = terms.iterator
    while (it.hasNext) {
      evaluateTerm(it.next(), view) match {
        case Verdict.Matched       => return Verdict.Matched
        case f: Verdict.Failed     => if (failed.isEmpty) failed = Some(f)
        case Verdict.NotMatched    => notMatched = true
        case m: Verdict.Missing    => if (missing.isEmpty) missing = Some(m)
      }
    }
    failed.orElse(if (notMatched) Some(Verdict.NotMatched) else None).orElse(missing).getOrElse(Verdict.NotMatched)
  }

  private def evaluateTerm(term: Term, view: EventView): Verdict = term match {
    case line: ConditionLine => evaluateLine(line, view)
    case AnyOf(lines)        => anyOf(lines, view)
  }

  def evaluateLine(line: ConditionLine, view: EventView): Verdict =
    lookup(line.field, view) match {
      case Left(verdict) => verdict
      case Right(node)   => applyOperator(line.field.text, line.operator, node)
    }

  /** 필드 값을 찾는다. 없거나 `null`이면 `Missing`, `raw`가 깨졌거나 경로 중간이 객체가 아니면 `Failed`. */
  private def lookup(ref: FieldRef, view: EventView): Either[Verdict, JsonNode] =
    if (!ref.readsRaw) {
      val node = view.event.get(ref.text)
      if (node == null || node.isNull) Left(Verdict.Missing(ref.text)) else Right(node)
    } else
      view.raw match {
        case RawState.Absent         => Left(Verdict.Missing(DetectRule.RawField))
        case RawState.Broken(reason) => Left(Verdict.Failed(reason))
        case RawState.Parsed(root)   =>
          var current = root
          val steps   = ref.rawPath.iterator
          var walked  = DetectRule.RawField
          while (steps.hasNext) {
            val step = steps.next()
            if (!current.isObject)
              return Left(Verdict.Failed(s"'$walked' 가 객체가 아니라 '${ref.text}' 경로를 따라갈 수 없다"))
            val next = current.get(step)
            walked = s"$walked.$step"
            if (next == null || next.isNull) return Left(Verdict.Missing(walked))
            current = next
          }
          Right(current)
      }

  private def applyOperator(field: String, operator: Operator, node: JsonNode): Verdict = operator match {
    case Operator.Equal(expected) =>
      if (node.isContainerNode) typeError(field, "equal", "스칼라(객체 · 배열이 아닌 값)")
      else verdict(scalarText(node) == expected)

    case Operator.In(values) =>
      if (node.isContainerNode) typeError(field, "in", "스칼라(객체 · 배열이 아닌 값)")
      else verdict(values.contains(scalarText(node)))

    case Operator.NotIn(values) =>
      if (node.isContainerNode) typeError(field, "not_in", "스칼라(객체 · 배열이 아닌 값)")
      else verdict(!values.contains(scalarText(node)))

    case op: Operator.Regex =>
      if (!node.isTextual) typeError(field, "regex", "문자열")
      else verdict(op.finds(node.asText()))

    case op: Operator.NotRegex =>
      if (!node.isTextual) typeError(field, "not_regex", "문자열")
      else verdict(!op.finds(node.asText()))

    case Operator.Contains(part) =>
      if (!node.isTextual) typeError(field, "contains", "문자열")
      else verdict(node.asText().contains(part))

    case Operator.Prefix(head) =>
      if (!node.isArray) typeError(field, "prefix", "문자열 목록")
      else {
        var hit = false
        val it  = node.elements()
        while (it.hasNext) {
          val item = it.next()
          if (item.isNull) ()                                   // 빈 칸은 표시가 아니다
          else if (!item.isTextual) return typeError(field, "prefix", "문자열 목록")
          else if (item.asText().startsWith(head)) hit = true
        }
        verdict(hit)
      }

    case op: Operator.IpPermission => IpPermissionCheck.evaluate(field, op, node)
  }

  private def verdict(hit: Boolean): Verdict = if (hit) Verdict.Matched else Verdict.NotMatched

  private def typeError(field: String, op: String, expected: String): Verdict =
    Verdict.Failed(s"필드 '$field' 의 값이 $op 에 맞지 않는다($expected 이어야 한다)")

  /** 스칼라를 문자열로. 숫자는 꼬리 0 · 지수 표기 없이(22.0 → "22") — 파서가 규칙 값에 쓰는 규칙과 같다. */
  def scalarText(node: JsonNode): String =
    if (node == null || node.isNull) ""
    else if (node.isTextual) node.asText()
    else if (node.isNumber) node.decimalValue().stripTrailingZeros().toPlainString
    else if (node.isBoolean) node.asText()
    else ""

  private def firstLine(message: String): String =
    Option(message).map(_.linesIterator.toList.headOption.getOrElse("")).getOrElse("")

  /**
   * 권한 항목 검사(`ip_permission`) — 보안 그룹 호출의 `requestParameters`를 받아 권한 항목을 **하나씩** 본다.
   *
   * - 권한 항목: `ipPermissions.items[]`. 없거나 비었으면 옛 호출 방식으로 보고, `requestParameters` 바로 아래의
   *   `ipProtocol` · `fromPort` · `toPort` · `cidrIp`(· `cidrIpv6`)를 항목 하나로 감싼다(G-04 · G-16).
   * - 한 항목 안에서 ① 허용 대역이 규칙의 `cidrs` 가운데 하나이고 ② 포트가 걸리면 일치다. 항목을 넘나들며 보지 않는다.
   * - 포트가 걸린다: 프로토콜이 `-1`(모든 프로토콜)이면 포트를 보지 않고 걸린다. TCP · UDP(`tcp` · `udp` · `6` · `17`)면
   *   `fromPort`~`toPort`가 규칙의 `ports`와 하나라도 겹치면 걸린다. ICMP를 비롯한 그 밖의 프로토콜은 포트가 아니라 걸리지 않는다.
   * - 대역은 적힌 문자열 그대로 견준다(`0.0.0.0/0` · `::/0`). 대역 계산은 하지 않는다.
   * - 모양이 틀린 항목 · 대역이 섞여 있어도 다른 데서 걸리면 일치다. 걸린 것이 없을 때만 평가 오류로 넘긴다(`any`와 같다).
   */
  private object IpPermissionCheck {
    private val PortProtocols = Set("tcp", "udp", "6", "17")
    private val AllProtocols  = "-1"
    private val LegacyKeys    = Vector("ipProtocol", "fromPort", "toPort", "cidrIp", "cidrIpv6")

    def evaluate(field: String, op: Operator.IpPermission, params: JsonNode): Verdict = {
      if (!params.isObject) return typeError(field, "ip_permission", "객체(requestParameters)")

      val items: Vector[JsonNode] = permissionItems(params) match {
        case Left(reason) => return Verdict.Failed(reason)
        case Right(found) => found
      }
      if (items.isEmpty) return Verdict.Missing(s"$field.ipPermissions")

      val results = items.map(itemMatches(_, op))
      if (results.contains(Right(true))) Verdict.Matched
      else results.collectFirst { case Left(reason) => Verdict.Failed(reason) }.getOrElse(Verdict.NotMatched)
    }

    /** 권한 항목 목록 — `ipPermissions.items[]`가 있으면 그것, 없으면 옛 호출 방식의 항목 하나(그것도 없으면 빈 목록). */
    private def permissionItems(params: JsonNode): Either[String, Vector[JsonNode]] = {
      val permissions = params.get("ipPermissions")
      val listed: Vector[JsonNode] =
        if (permissions == null || permissions.isNull) Vector.empty
        else if (permissions.isObject) {
          val items = permissions.get("items")
          if (items == null || items.isNull) Vector.empty
          else if (!items.isArray) return Left("ipPermissions.items 가 목록이 아니다")
          else elements(items)
        } else if (permissions.isArray) elements(permissions)
        else return Left("ipPermissions 가 객체 · 목록이 아니다")

      if (listed.nonEmpty) Right(listed)
      else if (LegacyKeys.exists(k => params.hasNonNull(k))) Right(Vector(params)) // 옛 호출 방식 — 항목 하나
      else Right(Vector.empty)
    }

    private def itemMatches(item: JsonNode, op: Operator.IpPermission): Either[String, Boolean] =
      if (!item.isObject) Left("ipPermissions.items 에 객체가 아닌 항목이 있다")
      else portHit(item, op.ports).flatMap { ports =>
        val cidrs = itemCidrs(item)
        if (ports && cidrs.exists(_.exists(op.cidrs.contains))) Right(true)
        else cidrs.collectFirst { case Left(reason) => Left(reason) }.getOrElse(Right(false))
      }

    /**
     * 항목의 허용 대역 — `ipRanges.items[].cidrIp` · `ipv6Ranges.items[].cidrIpv6`, 옛 방식은 `cidrIp` · `cidrIpv6`.
     * 모양이 틀린 대역은 버리지 않고 Left(이유)로 남긴다.
     */
    private def itemCidrs(item: JsonNode): Vector[Either[String, String]] =
      ranges(item.get("ipRanges"), "cidrIp") ++
        ranges(item.get("ipv6Ranges"), "cidrIpv6") ++
        cidr(item, "cidrIp") ++
        cidr(item, "cidrIpv6")

    /** 대역 하나. 칸이 없거나 null이면 대역이 없는 것이고, 있는데 문자열이 아니면 Left. */
    private def cidr(node: JsonNode, key: String): Option[Either[String, String]] =
      Option(node.get(key)).filter(!_.isNull).map { value =>
        if (value.isTextual) Right(value.asText().trim) else Left(s"권한 항목의 $key 가 문자열이 아니다")
      }

    /** 대역 목록. `items`가 없는 빈 객체(`"ipRanges": {}`)는 대역이 없는 정상 기록이다(IPv6만 연 경우 등). */
    private def ranges(node: JsonNode, key: String): Vector[Either[String, String]] = {
      if (node == null || node.isNull) return Vector.empty
      val list =
        if (node.isObject) Option(node.get("items")).filter(!_.isNull).getOrElse(mapper.createArrayNode())
        else node
      if (!list.isArray) return Vector(Left(s"권한 항목의 대역 목록($key)이 목록이 아니다"))
      elements(list).flatMap { range =>
        if (range.isObject) cidr(range, key) else Some(Left(s"권한 항목의 대역 목록($key)에 객체가 아닌 항목이 있다"))
      }
    }

    private def portHit(item: JsonNode, ports: Vector[Int]): Either[String, Boolean] = {
      val protocol = Option(item.get("ipProtocol")).filter(!_.isNull).map(scalarText).map(_.trim.toLowerCase(Locale.ROOT))
      protocol match {
        case Some(AllProtocols)                     => Right(true)
        case Some(p) if PortProtocols.contains(p)   =>
          for {
            from <- port(item, "fromPort")
            to   <- port(item, "toPort")
          } yield (from, to) match {
            case (Some(f), Some(t)) => val (lo, hi) = (math.min(f, t), math.max(f, t)); ports.exists(p => p >= lo && p <= hi)
            case (Some(f), None)    => ports.contains(f)
            case (None, Some(t))    => ports.contains(t)
            case (None, None)       => false
          }
        case _ => Right(false) // ICMP · ICMPv6 · 그 밖 · 프로토콜 없음 — 포트가 아니다
      }
    }

    private def port(item: JsonNode, key: String): Either[String, Option[Int]] = {
      val node = item.get(key)
      if (node == null || node.isNull) Right(None)
      else if (node.isIntegralNumber && node.canConvertToInt) Right(Some(node.asInt()))
      else if (node.isTextual && node.asText().trim.matches("-?[0-9]{1,5}")) Right(Some(node.asText().trim.toInt))
      else Left(s"권한 항목의 $key 가 정수가 아니다: $node")
    }

    private def elements(array: JsonNode): Vector[JsonNode] = {
      val out = Vector.newBuilder[JsonNode]
      val it  = array.elements()
      while (it.hasNext) out += it.next()
      out.result()
    }
  }
}
