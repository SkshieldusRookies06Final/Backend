package detect.matcher
import detect.model.{DetectRule, RuleSet}
import detect.rule.RuleHashing

import java.time.Instant
import java.util.Locale

import scala.util.control.NonFatal

import com.fasterxml.jackson.databind.{JsonNode, ObjectMapper}

import ConditionEvaluator.Verdict


/**
 * 최소 대조기 — 이벤트 하나를 규칙판 전체에 대어 보고, 걸리면 알림 JSON 한 줄을 만든다.
 *
 * - 처음 맞은 규칙에서 멈추지 않고 모든 규칙에 대어 본다(멀티 라벨). 알림은 이벤트당 한 건이다.
 * - 규칙 하나의 판정은 `ConditionEvaluator`(T-002)가 한다. 필드 없음은 `on_missing`(T-003), 평가 오류는 `ruleError`로 돌려
 *   DLQ로 보낸다(T-004).
 */
object MinimalMatcher {
  // 결과를 담는 값

  final case class RuleMatch(ruleId: String, priority: String, groupName: String, groupValue: String, engine: String)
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

  /**
   * 걸린 규칙 하나 — UDF가 돌려주는 복합 타입의 항목이다(G06a-T-002 제약 — `{rule_id, priority, group}`).
   * 배열 조립 · 정렬 · 대표 규칙은 G-06b(`MatchedRules`)가 한다.
   */
  final case class MatchedRule(ruleId: String, priority: String, groupName: String, groupValue: String)

  /**
   * 이벤트 하나를 대조한 결과 — 평가 UDF가 Spark에 돌려주는 구조체(`struct`)다.
   *
   * - `alert`: 걸린 규칙이 있으면 `alerts.new`에 쓸 탐지 결과 JSON, 없으면 null
   * - `alertKey`: `alert`의 Kafka 키(`대표 규칙 번호|그룹 값`). `alert`가 있을 때만 있다
   * - `ruleError`: 평가 오류가 있으면 사유(규칙 번호: 이유), 없으면 null — 있으면 그 이벤트를 `RULE_ERROR` DLQ로 보낸다(T-004)
   * - `sourceType`: 이벤트의 `source_type` — DLQ 메시지의 키. 이벤트를 읽을 수 없거나 값이 없으면 null
   * - `matched`: 걸린 규칙 목록(규칙 번호 순)
   *
   * 키를 여기서 만드는 이유: 이벤트를 이미 한 번 읽었으니, Spark 쪽에서 알림 JSON이나 원본 이벤트를
   * `get_json_object`로 다시 파싱하지 않게 하려는 것이다. 알림 JSON의 모양이 바뀌어도 키는 영향을 받지 않는다.
   *
   * 알림과 오류가 함께 있을 수 있다(한 규칙은 걸리고 다른 규칙은 오류). 그때는 둘 다 쓴다 — 걸린 규칙의 알림을 버리지 않고,
   * 오류 난 규칙 때문에 그 이벤트를 DLQ에도 남긴다.
   */
  final case class DetectOutcome(
    alert: Option[String],
    alertKey: Option[String],
    ruleError: Option[String],
    sourceType: Option[String],
    matched: Seq[MatchedRule]
  )

  private def mapper: ObjectMapper = Holder.mapper
  private object Holder { val mapper: ObjectMapper = new ObjectMapper() }


  /** 이벤트 JSON을 읽어 모든 규칙에 대어 본다. 읽을 수 없거나, event_id가 없거나, source_type이 허용 값이 아니면 Left(이유). */
  def evaluate(ruleSet: RuleSet, eventJson: String): Either[String, EventEvaluation] =
    readEvent(eventJson).flatMap(evaluateEvent(ruleSet, _))

  /** 이벤트 JSON 문자열을 객체로 읽는다. 비었거나 JSON 객체가 아니면 Left(이유). */
  private def readEvent(eventJson: String): Either[String, JsonNode] = {
    if (eventJson == null || eventJson.trim.isEmpty) return Left("이벤트 값이 비었다")

    val event: JsonNode =
      try mapper.readTree(eventJson)
      catch { case e: Exception => return Left(s"이벤트가 JSON으로 읽히지 않는다: ${e.getMessage}") }

    if (event == null || !event.isObject) Left("이벤트가 JSON 객체가 아니다") else Right(event)
  }

  /** 읽어 둔 이벤트 객체를 모든 규칙에 대어 본다. event_id가 없거나 source_type이 허용 값이 아니면 Left(이유). */
  private def evaluateEvent(ruleSet: RuleSet, event: JsonNode): Either[String, EventEvaluation] = {
    val eventId = scalarTextOrEmpty(event.get("event_id"))
    if (eventId.isEmpty)
      return Left("event_id 가 없다 — 탐지 결과의 detection_id를 만들 수 없다")

    // 허용 값이 아니면 모든 규칙이 "내 로그가 아니다"로 거른다 — 알림도 DLQ도 없이 사라지지 않게 여기서 막는다
    val sourceType = scalarTextOrEmpty(event.get("source_type"))
    if (!DetectRule.AllowedSourceTypes.contains(sourceType))
      return Left("source_type 이 없거나 허용 값이 아니다 — 대어 볼 규칙을 고를 수 없다")

    val occurredAt = scalarTextOrEmpty(event.get("@timestamp"))
    val httpMethod = optionalScalarText(event.get("http_method"))
    val urlPath    = optionalScalarText(event.get("url_path"))
    val urlQuery   = optionalScalarText(event.get("url_query")).map(maskUrlQuery)

    val matched     = Vector.newBuilder[RuleMatch]
    val skipped     = Vector.newBuilder[String]
    val failed      = Vector.newBuilder[RuleFailure]
    val notMatched  = Vector.newBuilder[String]
    val filteredOut = Vector.newBuilder[String]

    val view = new ConditionEvaluator.EventView(event)   // raw는 그것을 보는 규칙이 처음 물을 때 한 번만 읽는다

    ruleSet.simpleRules.foreach { rule =>
      if (!rule.seesSourceType(sourceType)) filteredOut += rule.id
      else
        // 예상 못 한 예외는 그 규칙의 평가 오류로 남긴다 — 밖으로 새면 배치가 실패하고, 재시작해도 같은 이벤트에서 또 멈춘다
        try ConditionEvaluator.evaluate(rule, view) match {
          case Verdict.Matched =>
            matched += RuleMatch(rule.id, rule.priority, rule.groupBy, groupValue(rule, event), rule.engine)
          case Verdict.NotMatched      => notMatched += rule.id
          case Verdict.Missing(field)  => onMissing(rule, field, skipped, failed)
          case Verdict.Failed(reason)  => failed += RuleFailure(rule.id, reason)
        } catch {
          case NonFatal(e) => failed += RuleFailure(rule.id, s"평가 중 예외: ${e.getClass.getSimpleName}")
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
   * 조건 필드가 이벤트에 없을 때 — 그 규칙 행의 `on_missing`을 따른다(G06a-T-003).
   * 허용 값은 `skip` 하나다(미지정도 `skip` — 파서가 채운다). `skip`이면 그 규칙을 건너뛴다: 알림도 DLQ도 없다.
   * 파서가 다른 값을 막지만, 혹시 들어오면 조용히 건너뛰지 않고 평가 오류로 남긴다.
   */
  private def onMissing(
      rule: DetectRule,
      field: String,
      skipped: scala.collection.mutable.Builder[String, Vector[String]],
      failed: scala.collection.mutable.Builder[RuleFailure, Vector[RuleFailure]]
  ): Unit =
    rule.onMissing match {
      case "skip" => skipped += rule.id
      case other  => failed += RuleFailure(rule.id, s"필드 '$field' 가 없는데 on_missing '$other' 는 지원하지 않는다")
    }

  /** 그룹 키 값 — 필드가 없으면 빈 값(팀 결정 D-03). */
  def groupValue(rule: DetectRule, event: JsonNode): String =
    scalarTextOrEmpty(event.get(rule.groupBy))


  /**
   * 걸린 규칙이 있으면 알림 JSON 한 줄, 없으면 None. 칸은 알림 명세(02-3_Alert.md)를 따른다.
   * 규칙 여럿에 걸려도 알림은 한 건이다 — 대표 규칙이 rule_id · priority · group이 되고, 전부는 matched_rules에 담긴다.
   * detectedAt은 테스트에서 값을 고정할 수 있게 밖에서 받는다.
   */
  def alertJson(evaluation: EventEvaluation, detectedAt: Instant = Instant.now()): Option[String] = {
    if (evaluation.matched.isEmpty) return None

    // 대표 규칙: 지금은 걸린 것 가운데 첫 번째(id 순). G-06b에서 위험 등급 순 → 같으면 id 순으로 바꾼다
    val ordered = evaluation.matched
    val head    = ordered.head

    val root = mapper.createObjectNode()
    // detection_id = sha256(event_id | 걸린 규칙 번호 정렬) — 다시 처리해도 같은 값이라 G-07이 중복을 버린다
    root.put("detection_id", RuleHashing.detectionId(evaluation.eventId, ordered.map(_.ruleId)))
    root.put("rule_id", head.ruleId)
    root.put("engine", head.engine)   // 걸릴 때 규칙에서 함께 담아 둔 값 — 알림마다 규칙판을 다시 훑지 않는다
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

  /**
   * 평가 UDF의 본체 — 이벤트 하나를 대조해 `DetectOutcome`을 돌려준다.
   *
   * 순수 함수다: 같은 규칙판 · 같은 이벤트 · 같은 `detectedAtMillis`면 같은 답이다. 시각은 드라이버가 배치마다 정해 넘긴다
   * (G06a-T-002 제약 — 평가 UDF 안에서 현재 시각을 읽지 않는다).
   *
   * 이벤트 자체를 읽을 수 없거나(JSON 아님) `event_id`가 없거나 `source_type`이 허용 값이 아니면 규칙에 대어 볼 수 없다.
   * 버리지 않고 평가 오류로 돌려 DLQ에 남긴다(「처리에 실패한 메시지는 버리지 않는다」).
   *
   * 규칙 하나의 예외는 `evaluateEvent`가 그 규칙의 오류로 잡는다. 여기서 잡는 것은 그 밖에서 난 예외(이벤트의 공통 칸을 읽다가)다.
   * 메모리 부족처럼 JVM이 위험한 오류는 `NonFatal`이 아니라서 잡지 않는다.
   */
  def detect(ruleSet: RuleSet, eventJson: String, detectedAtMillis: Long): DetectOutcome =
    try detectEvent(ruleSet, eventJson, detectedAtMillis)
    catch { case NonFatal(e) => unreadable(s"대조 중 예외: ${e.getClass.getSimpleName}", sourceType = None) }

  private def detectEvent(ruleSet: RuleSet, eventJson: String, detectedAtMillis: Long): DetectOutcome =
    readEvent(eventJson) match {
      case Left(reason) => unreadable(reason, sourceType = None)
      case Right(event) =>
        // event_id가 없어 대조하지 못해도 source_type은 읽을 수 있다 — DLQ 키로 쓴다
        val sourceType = optionalScalarText(event.get("source_type"))
        evaluateEvent(ruleSet, event) match {
          case Left(reason) => unreadable(reason, sourceType)
          case Right(ev) =>
            val error =
              if (ev.failed.isEmpty) None
              else Some(ev.failed.map(f => s"${f.ruleId}: ${f.reason}").mkString(" / "))
            DetectOutcome(
              alert = alertJson(ev, Instant.ofEpochMilli(detectedAtMillis)),
              alertKey = ev.matched.headOption.map(alertKey),
              ruleError = error,
              sourceType = sourceType,
              matched = ev.matched.map(m => MatchedRule(m.ruleId, m.priority, m.groupName, m.groupValue))
            )
        }
    }

  /** 대조할 수 없는 이벤트 — 알림 없이 평가 오류로 돌려 DLQ에 남긴다. */
  private def unreadable(reason: String, sourceType: Option[String]): DetectOutcome =
    DetectOutcome(
      alert = None,
      alertKey = None,
      ruleError = Some(s"이벤트를 대조할 수 없다: $reason"),
      sourceType = sourceType,
      matched = Seq.empty
    )

  /**
   * 알림의 Kafka 키 — `대표 규칙 번호|그룹 값`. 같은 규칙 · 같은 그룹의 알림이 같은 파티션에 모인다
   * (쓰는 순서까지 보장하지는 않는다). 대표 규칙은 `alertJson`과 같은 것(걸린 것 가운데 첫 번째)을 쓴다.
   */
  def alertKey(head: RuleMatch): String = s"${head.ruleId}|${head.groupValue}"


  /** 스칼라를 문자열로. 숫자는 꼬리 0 · 지수 표기 없이(22.0 → "22") — 평가기와 같은 규칙을 쓴다. */
  def scalarText(node: JsonNode): String = ConditionEvaluator.scalarText(node)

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

  /**
   * url_query의 민감 파라미터 값만 ***로 가린다. 키는 소문자로 바꾸고 _ · -를 지워 비교한다(access_token = Access-Token).
   * 키 이름과 맨 앞 ?, 빈 조각은 그대로 둔다. 한계: 퍼센트 인코딩된 키(pass%77ord)는 못 잡는다.
   */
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