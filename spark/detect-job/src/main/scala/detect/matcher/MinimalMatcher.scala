package detect.matcher
import detect.model.{DetectRule, RuleSet}
import detect.rule.RuleHashing

import java.time.Instant
import java.util.Locale

import com.fasterxml.jackson.databind.{JsonNode, ObjectMapper}


/**
 * 최소 대조기 — 이벤트 하나를 규칙판 전체에 대어 보고, 걸리면 알림 JSON 한 줄을 만든다.
 *
 * 지키는 것:
 * - 모든 규칙에 대어 본다(처음 맞은 규칙에서 멈추지 않는다 — 멀티 라벨). 알림은 이벤트당 한 건이다.
 * - 한 건 규칙(engine = simple)만 대조한다. 건수 규칙(threshold)은 G-25a 몫이다.
 * - 조건은 equal 한 줄까지다. 그 밖의 연산자 · 여러 줄 AND · raw 경로는 T-002가 맡는다.
 * - 규칙판은 드라이버가 브로드캐스트한 RuleSet으로만 받는다. 여기서 DB에 붙지 않는다.
 */
object MinimalMatcher {
  // 결과를 담는 값

  final case class RuleMatch(ruleId: String, priority: String, groupName: String, groupValue: String)
    extends Serializable

  final case class RuleFailure(ruleId: String, reason: String) extends Serializable

  /**
   * 이벤트 하나의 대조 결과. 걸린 규칙뿐 아니라 나머지 갈래도 남겨 "왜 안 걸렸나"를 되짚을 수 있게 한다.
   */
  final case class EventEvaluation(
    eventId: String,                    // detection_id의 재료
    sourceType: String,                 // 로그 소스(cloudtrail · aws_waf · web)
    occurredAt: String,                 // 이벤트가 일어난 시각(@timestamp). 없으면 ""
    matched: Vector[RuleMatch],         // 걸림 → 하나 이상이면 알림
    skipped: Vector[String],            // 조건 필드가 없어 건너뜀(on_missing = skip)
    failed: Vector[RuleFailure],        // 평가 오류(T-004)
    notMatched: Vector[String],         // 조건을 봤지만 값이 다름
    filteredOut: Vector[String],        // source_types가 달라 조건도 안 봄
    httpMethod: Option[String] = None,  // 웹 로그일 때만
    urlPath: Option[String] = None,     // 웹 로그일 때만
    urlQuery: Option[String] = None     // 웹 로그일 때만 — 민감 값은 가린 상태
  ) extends Serializable {
    def isAlert: Boolean = matched.nonEmpty
  }

  sealed trait Verdict extends Serializable
  object Verdict {
    case object Matched      extends Verdict
    case object NotMatched   extends Verdict
    case object SkippedMissing extends Verdict
    final case class Failed(reason: String) extends Verdict
  }

  private def mapper: ObjectMapper = Holder.mapper
  private object Holder { val mapper: ObjectMapper = new ObjectMapper() }

  // ===========================================================================
  // ① 이벤트 하나 × 모든 규칙
  // ===========================================================================

  /** 이벤트 JSON을 읽어 모든 규칙에 대어 본다. 읽을 수 없거나 event_id가 없으면 Left(이유). */
  def evaluate(ruleSet: RuleSet, eventJson: String): Either[String, EventEvaluation] = {
    if (eventJson == null || eventJson.trim.isEmpty) return Left("이벤트 값이 비었다")

    val event: JsonNode =
      try mapper.readTree(eventJson)
      catch { case e: Exception => return Left(s"이벤트가 JSON으로 읽히지 않는다: ${e.getMessage}") }

    if (event == null || !event.isObject) return Left("이벤트가 JSON 객체가 아니다")

    val eventId = scalarTextOrEmpty(event.get("event_id"))
    if (eventId.isEmpty)
      return Left("event_id 가 없다 — 탐지 결과의 detection_id를 만들 수 없다")

    val sourceType = scalarTextOrEmpty(event.get("source_type"))
    val occurredAt = scalarTextOrEmpty(event.get("@timestamp"))
    val httpMethod = optionalScalarText(event.get("http_method"))
    val urlPath    = optionalScalarText(event.get("url_path"))
    val urlQuery   = optionalScalarText(event.get("url_query")).map(maskUrlQuery)

    val matched     = Vector.newBuilder[RuleMatch]
    val skipped     = Vector.newBuilder[String]
    val failed      = Vector.newBuilder[RuleFailure]
    val notMatched  = Vector.newBuilder[String]
    val filteredOut = Vector.newBuilder[String]

    ruleSet.rules.filter(_.engine == "simple").foreach { rule =>
      if (!rule.seesSourceType(sourceType)) filteredOut += rule.id
      else
        evaluateRule(rule, event) match {
          case Verdict.Matched =>
            matched += RuleMatch(rule.id, rule.priority, rule.groupBy, groupValue(rule, event))
          case Verdict.NotMatched     => notMatched += rule.id
          case Verdict.SkippedMissing => skipped += rule.id
          case Verdict.Failed(reason) => failed += RuleFailure(rule.id, reason)
        }
    }

    Right(
      EventEvaluation(
        eventId = eventId,
        sourceType = sourceType,
        occurredAt = occurredAt,
        matched = matched.result(),
        skipped = skipped.result(),
        failed = failed.result(),
        notMatched = notMatched.result(),
        filteredOut = filteredOut.result(),
        httpMethod = httpMethod,
        urlPath = urlPath,
        urlQuery = urlQuery
      )
    )
  }

  /**
   * 규칙 하나 판정 — equal 한 줄.
   * 필드 없음 · null → 건너뜀 / 배열 · 객체 → 오류 / 값 전체가 같으면 → 맞음(부분 문자열 아님) / 그 밖 → 안 맞음
   */
  def evaluateRule(rule: DetectRule, event: JsonNode): Verdict = {
    val line = rule.condition.single          // T-001 파서는 한 줄짜리만 통과시킨다
    val node = event.get(line.field)

    if (node == null || node.isNull) Verdict.SkippedMissing
    else if (node.isContainerNode)
      Verdict.Failed(s"필드 '${line.field}' 의 값이 스칼라가 아니다(객체 · 배열)")
    else if (scalarText(node) == line.value) Verdict.Matched
    else Verdict.NotMatched
  }

  /** 그룹 키 값 — 필드가 없으면 빈 값(팀 결정 D-03). */
  def groupValue(rule: DetectRule, event: JsonNode): String =
    scalarTextOrEmpty(event.get(rule.groupBy))

  // ===========================================================================
  // ② 알림 한 건(alerts.new 메시지 값)
  // ===========================================================================

  /**
   * 걸린 규칙이 있으면 알림 JSON 한 줄, 없으면 None. 칸은 알림 명세(02-3_Alert.md)를 따른다.
   * 규칙 여럿에 걸려도 알림은 한 건이다 — 대표 규칙이 rule_id · priority · group이 되고, 전부는 matched_rules에 담긴다.
   * detectedAt은 테스트에서 값을 고정할 수 있게 밖에서 받는다.
   */
  def alertJson(
                 evaluation: EventEvaluation,
                 ruleSet: RuleSet,
                 detectedAt: Instant = Instant.now()
               ): Option[String] = {
    if (evaluation.matched.isEmpty) return None

    // 대표 규칙: 지금은 걸린 것 가운데 첫 번째(id 순). G-06b에서 위험 등급 순 → 같으면 id 순으로 바꾼다
    val ordered = evaluation.matched
    val head    = ordered.head
    val engine  = ruleSet.rules.find(_.id == head.ruleId).map(_.engine).getOrElse("simple")

    val root = mapper.createObjectNode()
    // detection_id = sha256(event_id | 걸린 규칙 번호 정렬) — 다시 처리해도 같은 값이라 G-07이 중복을 버린다
    root.put("detection_id", RuleHashing.detectionId(evaluation.eventId, ordered.map(_.ruleId)))
    root.put("rule_id", head.ruleId)
    root.put("engine", engine)
    root.put("source_type", evaluation.sourceType)
    root.put("priority", head.priority)

    val group = root.putObject("group")
    group.put("name", head.groupName)
    group.put("value", head.groupValue)

    val matchedRules = root.putArray("matched_rules")
    ordered.foreach { match_ =>
      val item = matchedRules.addObject()
      item.put("rule_id", match_.ruleId)
      item.put("priority", match_.priority)
      val itemGroup = item.putObject("group")
      itemGroup.put("name", match_.groupName)
      itemGroup.put("value", match_.groupValue)
    }

    root.put("occurred_at", evaluation.occurredAt)
    root.put("detected_at", RuleHashing.formatInstant(detectedAt))
    evaluation.httpMethod.foreach(root.put("http_method", _))
    evaluation.urlPath.foreach(root.put("url_path", _))
    evaluation.urlQuery.foreach(root.put("url_query", _))

    Some(mapper.writeValueAsString(root))
  }

  def evaluateAndDraft(ruleSet: RuleSet, eventJson: String): Option[String] =
    evaluate(ruleSet, eventJson) match {
      case Left(_)   => None
      case Right(ev) => alertJson(ev, ruleSet)
    }

  // ===========================================================================
  // ③ 값 다루기
  // ===========================================================================

  /** 스칼라를 문자열로. 숫자는 꼬리 0 · 지수 표기 없이(22.0 → "22") */
  def scalarText(node: JsonNode): String =
    if (node == null || node.isNull) ""
    else if (node.isTextual) node.asText()
    else if (node.isNumber) node.decimalValue().stripTrailingZeros().toPlainString
    else if (node.isBoolean) node.asText()
    else ""

  private def scalarTextOrEmpty(node: JsonNode): String =
    if (node == null || node.isNull || node.isContainerNode) "" else scalarText(node)

  private val SensitiveQueryKeys: Set[String] = Set(
    "password",
    "passwd",
    "pwd",
    "token",
    "accesstoken",
    "refreshtoken",
    "apikey",
    "secret",
    "session",
    "sessionid",
    "email"
  )
  
  def maskUrlQuery(query: String): String = {
    if (query == null || query.isEmpty) return query
    val hasPrefix = query.startsWith("?")
    val body      = if (hasPrefix) query.substring(1) else query
    val masked = body
      .split("&", -1)
      .map { pair =>
        val eqIdx = pair.indexOf('=')
        if (eqIdx <= 0) pair
        else {
          val key        = pair.substring(0, eqIdx)
          val normalized = key.trim.toLowerCase(Locale.ROOT).replace("_", "").replace("-", "")
          if (SensitiveQueryKeys.contains(normalized)) s"$key=***"
          else pair
        }
      }
      .mkString("&")
    if (hasPrefix) s"?$masked" else masked
  }

  /** 값이 있으면 Some, 없거나 비면 None — 알림에 칸을 만들지 정하는 데 쓴다. */
  private def optionalScalarText(node: JsonNode): Option[String] = {
    val text = scalarTextOrEmpty(node)
    if (text.isEmpty) None else Some(text)
  }
}