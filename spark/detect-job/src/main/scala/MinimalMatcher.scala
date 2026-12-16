package spark.detectmodel.detect

import java.time.Instant
import java.util.Locale

import com.fasterxml.jackson.databind.{JsonNode, ObjectMapper}

import spark.detectmodel.detect.model.{DetectRule, RuleSet}
import spark.detectmodel.detect.rule.RuleHashing

/**
 * 최소 대조기 — T-001의 경계 안에서만 대조한다.
 *
 * - **이벤트마다 로드된 모든 규칙에 대어 본다**(처음 맞은 규칙에서 멈추지 않는다 — 멀티 라벨).
 * - 대조하는 것은 **한 건 규칙(`engine == "simple"`)** 뿐이다. 건수를 세는 규칙(`threshold`)은 조건 모양도 판정 방식도
 *   달라 여기서 대조하지 않는다 — `RuleSet`이 `thresholdRows`로 따로 모아 G-25a에 넘기고, 혹시 섞여 들어와도
 *   아래 `evaluate`에서 한 번 더 거른다(이중 방어).
 * - `source_types`로 먼저 거른다(규칙이 보는 로그 소스의 이벤트만).
 * - T-001의 조건 평가는 **`equal` 한 줄**까지다. `in` · `contains` · `prefix` · 여러 줄 AND ·
 *   원본 `raw` 경로 · 권한 항목 검사는 T-002가 맡는다(같은 평가 코드를 두 번 구현하지 않는다).
 * - 걸린 규칙을 모두 모아 **이벤트당 탐지 결과 1건**을 만든다.
 *   `matched_rules` 배열 조립 · 대표 규칙 정렬 · `detection_id` 확정은 G-06b가 마무리한다.
 *
 * 이 객체는 executor에서 돈다. 그래서 담는 값은 모두 직렬화 가능한 것뿐이고,
 * 규칙셋은 드라이버가 브로드캐스트한 `RuleSet`으로만 받는다(여기서 DB에 접속하지 않는다).
 */
object MinimalMatcher {

  /** 걸린 규칙 하나 — 알림의 `matched_rules` 항목이 될 값(규칙 번호 · 위험 등급 · 그룹 이름 · 그룹 값). */
  final case class RuleMatch(ruleId: String, priority: String, groupName: String, groupValue: String)
    extends Serializable

  /** 규칙을 평가하다 난 오류(필드 없음이 아니라 타입이 맞지 않는 값). T-004가 `RULE_ERROR`로 DLQ에 보낸다. */
  final case class RuleFailure(ruleId: String, reason: String) extends Serializable

  /**
   * 이벤트 한 건의 대조 결과 — "이 이벤트를 규칙들에 대어 보니 각각 어떻게 됐나"를 모두 남긴 표.
   *
   * 걸린 규칙(`matched`)만 들고 있지 않고, 안 걸린 규칙(`notMatched`) · 건너뛴 규칙(`skipped`) ·
   * 오류 난 규칙(`failed`) · 애초에 볼 소스가 아니던 규칙(`filteredOut`)까지 나눠 담는다.
   * 나중에 "왜 이 규칙이 안 걸렸지?"를 로그 · 테스트로 되짚을 수 있게 하려는 것이다.
   */
  final case class EventEvaluation(
                                    eventId: String,                    // 이벤트 번호 — 탐지 결과의 detection_id 재료
                                    sourceType: String,                 // 이 이벤트가 어느 로그 소스에서 왔는지
                                    occurredAt: String,                 // 이벤트가 실제로 일어난 시각(@timestamp)
                                    matched: Vector[RuleMatch],         // 걸린 규칙들 — 하나 이상이면 알림이 된다
                                    skipped: Vector[String],            // 필드가 없어 건너뛴 규칙 번호(on_missing=skip)
                                    failed: Vector[RuleFailure],        // 평가 중 오류가 난 규칙과 그 이유
                                    notMatched: Vector[String],         // 조건을 봤으나 값이 달라 안 걸린 규칙 번호
                                    filteredOut: Vector[String],        // source_types가 달라 보지도 않은 규칙 번호
                                    httpMethod: Option[String] = None,  // 있으면 알림에 실어 보내는 HTTP 메서드(웹 로그)
                                    urlPath: Option[String] = None,     // 있으면 싣는 URL 경로(웹 로그)
                                    urlQuery: Option[String] = None     // 있으면 싣는 쿼리 문자열 — 민감 값은 마스킹된 상태
                                  ) extends Serializable {
    def isAlert: Boolean = matched.nonEmpty   // 알림을 내야 하는 이벤트인가
  }

  /** 규칙 하나를 이벤트에 댄 판정 — 결과를 네 갈래로만 나눈다(맞음 · 안 맞음 · 건너뜀 · 오류). */
  sealed trait Verdict extends Serializable
  object Verdict {
    case object Matched      extends Verdict   // 조건이 맞았다 → 알림 후보
    case object NotMatched   extends Verdict   // 조건을 봤지만 값이 다르다
    case object SkippedMissing extends Verdict // 조건의 필드가 이벤트에 없다 → on_missing=skip에 따라 넘어간다
    final case class Failed(reason: String) extends Verdict   // 값 타입이 안 맞는 등 평가 자체가 안 됐다
  }

  private def mapper: ObjectMapper = Holder.mapper
  // ObjectMapper는 무거워서 한 번만 만든다. 읽기만 하므로 여러 태스크가 함께 써도 된다
  private object Holder { val mapper: ObjectMapper = new ObjectMapper() }

  // ---------------------------------------------------------------------------
  // 이벤트 한 건 → 대조 결과
  // ---------------------------------------------------------------------------

  /** 이벤트 JSON 하나를 규칙셋 전체에 댄다. 이벤트가 읽히지 않으면 `Left`. */
  def evaluate(ruleSet: RuleSet, eventJson: String): Either[String, EventEvaluation] = {
    // 빈 값은 JSON으로 읽기 전에 걸러 낸다
    if (eventJson == null || eventJson.trim.isEmpty) return Left("이벤트 값이 비었다")

    // 깨진 JSON은 배치를 멈추지 않고 이 이벤트만 뺀다(Left → 부르는 쪽이 null로 처리)
    val event: JsonNode =
      try mapper.readTree(eventJson)
      catch { case e: Exception => return Left(s"이벤트가 JSON으로 읽히지 않는다: ${e.getMessage}") }

    if (event == null || !event.isObject) return Left("이벤트가 JSON 객체가 아니다")

    // 이벤트 번호가 없으면 detection_id를 만들 수 없으므로 알림을 낼 수 없다 — 여기서 멈춘다
    val eventId = scalarTextOrEmpty(event.get("event_id"))
    if (eventId.isEmpty)
      return Left("event_id 가 없다 — 탐지 결과의 detection_id를 만들 수 없다")

    // 나머지 값들은 없으면 빈 문자열 · None으로 두고 계속 간다(없다고 대조를 포기하지는 않는다)
    val sourceType = scalarTextOrEmpty(event.get("source_type"))
    val occurredAt = scalarTextOrEmpty(event.get("@timestamp"))
    val httpMethod = optionalScalarText(event.get("http_method"))
    val urlPath    = optionalScalarText(event.get("url_path"))
    val urlQuery   = optionalScalarText(event.get("url_query")).map(maskUrlQuery)   // 알림에 싣기 전에 민감 값부터 가린다

    val matched     = Vector.newBuilder[RuleMatch]
    val skipped     = Vector.newBuilder[String]
    val failed      = Vector.newBuilder[RuleFailure]
    val notMatched  = Vector.newBuilder[String]
    val filteredOut = Vector.newBuilder[String]

    // 모든 규칙에 대어 본다 — first-match 금지.
    // 다만 한 건 규칙(simple)만 본다: threshold 규칙을 건수와 상관없이 1건마다 대조하면 로그인 실패 1번에도 알림이 울린다(G-25 분리).
    // RuleSet 이 이미 rules 에서 나눠 두었지만, 다른 경로로 섞여 들어와도 안전하도록 여기서도 거른다(이중 방어).
    ruleSet.rules.filter(_.engine == "simple").foreach { rule =>
      if (!rule.seesSourceType(sourceType)) filteredOut += rule.id   // 볼 소스가 아니면 조건 해석도 하지 않는다(비용 절약)
      else
        evaluateRule(rule, event) match {
          case Verdict.Matched =>
            matched += RuleMatch(rule.id, rule.priority, rule.groupBy, groupValue(rule, event))   // 그룹 값까지 여기서 뽑아 둔다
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
   * T-001의 조건 평가 — `equal` 한 줄.
   *
   * - 필드가 없으면 `on_missing`을 따른다. 지금 허용 값은 `skip` 하나라서 걸리지 않은 것으로 본다
   *   (T-003이 `on_missing` 처리를 맡는다).
   * - 필드가 있는데 스칼라가 아니면(객체 · 배열) 타입이 맞지 않는 값이다 → `Failed`(T-004가 DLQ).
   * - `equal`은 값 전체를 견준다(부분 문자열 비교가 아니다).
   */
  def evaluateRule(rule: DetectRule, event: JsonNode): Verdict = {
    val line = rule.condition.single          // T-001은 한 줄짜리 조건만 통과시켰으므로 첫 줄이 조건 전체다
    val node = event.get(line.field)

    if (node == null || node.isNull) Verdict.SkippedMissing                              // 필드 없음 · null → 건너뜀
    else if (node.isContainerNode)
      Verdict.Failed(s"필드 '${line.field}' 의 값이 스칼라가 아니다(객체 · 배열)")            // 견줄 수 없는 모양 → 오류
    else if (scalarText(node) == line.value) Verdict.Matched                             // 문자열로 만든 값과 규칙 값을 통째로 비교
    else Verdict.NotMatched
  }

  /** 그룹 키 값 — 필드 값이 없으면 빈 값으로 싣는다(팀 결정 D-03). */
  def groupValue(rule: DetectRule, event: JsonNode): String =
    scalarTextOrEmpty(event.get(rule.groupBy))   // 같은 그룹 값끼리 묶어 볼 수 있게 이벤트에서 그대로 꺼낸다

  // ---------------------------------------------------------------------------
  // 탐지 결과(alerts.new 메시지) 한 건
  // ---------------------------------------------------------------------------

  /**
   * 대조 결과 → `alerts.new` 메시지(JSON 한 줄). 걸린 규칙이 없으면 `None`.
   *
   * 필드는 알림 명세 10개(`02-3_Alert.md`)를 따른다.
   *
   * G-06b가 마무리할 곳(이 함수의 주석 `G-06b`):
   * - 걸린 규칙 정렬(위험 등급 P1 → P3, 같으면 규칙 번호)과 **대표 규칙** 확정
   * - 그에 맞춘 `rule_id` · `priority` · `group`(지금은 로드 순서의 첫 규칙이다)
   */
  def alertJson(
                 evaluation: EventEvaluation,
                 ruleSet: RuleSet,
                 detectedAt: Instant = Instant.now()   // 탐지 시각 — 테스트에서 값을 고정할 수 있게 밖에서 넣게 해 두었다
               ): Option[String] = {
    // 걸린 규칙이 없으면 알릴 것이 없다
    if (evaluation.matched.isEmpty) return None

    // G-06b: 위험 등급 높은 순 → 규칙 번호 순으로 정렬하고 맨 앞을 대표 규칙으로 삼는다.
    //        T-001은 규칙셋 로드 순서(id 오름차순) 그대로 둔다.
    val ordered = evaluation.matched
    val head    = ordered.head                                                                 // 지금은 첫 번째 걸린 규칙이 대표
    val engine  = ruleSet.rules.find(_.id == head.ruleId).map(_.engine).getOrElse("simple")     // 대표 규칙의 대조 방식

    val root = mapper.createObjectNode()
    root.put("detection_id", RuleHashing.detectionId(evaluation.eventId, ordered.map(_.ruleId)))  // 이벤트 + 걸린 규칙들로 만든 고유 번호
    root.put("rule_id", head.ruleId)          // 대표 규칙 번호(G-06b에서 확정 예정)
    root.put("engine", engine)
    root.put("source_type", evaluation.sourceType)
    root.put("priority", head.priority)

    // group — 대표 규칙의 그룹 키 이름과 이 이벤트의 값(묶어 보기의 열쇠)
    val group = root.putObject("group")
    group.put("name", head.groupName)
    group.put("value", head.groupValue)

    // matched_rules — 걸린 규칙을 모두 담는다(대표 하나만 남기면 멀티 라벨 정보가 사라진다)
    val matchedRules = root.putArray("matched_rules")
    ordered.foreach { match_ =>
      val item = matchedRules.addObject()
      item.put("rule_id", match_.ruleId)
      item.put("priority", match_.priority)
      val itemGroup = item.putObject("group")
      itemGroup.put("name", match_.groupName)
      itemGroup.put("value", match_.groupValue)
    }

    root.put("occurred_at", evaluation.occurredAt)                                  // 이벤트가 일어난 시각
    root.put("detected_at", RuleHashing.formatInstant(detectedAt))                    // 우리가 탐지한 시각
    // 웹 로그일 때만 있는 값 — 없으면 알림에 칸 자체를 만들지 않는다(빈 문자열로 채우지 않는다)
    evaluation.httpMethod.foreach(root.put("http_method", _))
    evaluation.urlPath.foreach(root.put("url_path", _))
    evaluation.urlQuery.foreach(root.put("url_query", _))

    Some(mapper.writeValueAsString(root))
  }

  /** Spark UDF가 부르는 한 줄짜리 입구 — 알림 JSON 또는 `null`. */
  def evaluateAndDraft(ruleSet: RuleSet, eventJson: String): Option[String] =
    evaluate(ruleSet, eventJson) match {
      case Left(_)   => None                        // 읽히지 않는 이벤트는 조용히 버린다(알림 없음)
      case Right(ev) => alertJson(ev, ruleSet)      // 걸린 규칙이 없으면 여기서 None이 된다
    }

  // ---------------------------------------------------------------------------
  // 값 다루기
  // ---------------------------------------------------------------------------

  /** 스칼라 값을 문자열로 — 숫자는 지수 표기 · 꼬리 0 없이(`22` · `22.5`). */
  def scalarText(node: JsonNode): String =
    if (node == null || node.isNull) ""
    else if (node.isTextual) node.asText()
    else if (node.isNumber) node.decimalValue().stripTrailingZeros().toPlainString   // 22.0과 22가 다르게 보이지 않게 통일
    else if (node.isBoolean) node.asText()
    else "" // 객체 · 배열은 스칼라가 아니다

  private def scalarTextOrEmpty(node: JsonNode): String =
    if (node == null || node.isNull || node.isContainerNode) "" else scalarText(node)   // 없는 값과 견줄 수 없는 값을 빈 문자열로

  // URL 쿼리에 흔히 실려 나가는 민감한 이름들 — 알림 · 로그에 값이 그대로 남으면 안 되는 것들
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

  /** `url_query`의 민감 파라미터 값만 `***`로 마스킹한다(소문자화 + `_`·`-` 제거 후 비교, 키 이름은 원형 유지). */
  def maskUrlQuery(query: String): String = {
    if (query == null || query.isEmpty) return query
    val hasPrefix = query.startsWith("?")                                     // 맨 앞 물음표는 원래대로 되돌려 주려고 기억해 둔다
    val body      = if (hasPrefix) query.substring(1) else query
    val masked = body
      .split("&", -1)                                                         // 빈 조각도 유지한다(빈 파라미터가 사라지지 않게)
      .map { pair =>
        val eqIdx = pair.indexOf('=')
        if (eqIdx <= 0) pair                                                  // `=`가 없거나 이름이 빈 조각은 손대지 않는다
        else {
          val key        = pair.substring(0, eqIdx)
          // `access_token` · `access-token` · `ACCESS_TOKEN`을 같은 이름으로 보려고 소문자화하고 구분자를 지운다
          val normalized = key.trim.toLowerCase(Locale.ROOT).replace("_", "").replace("-", "")
          if (SensitiveQueryKeys.contains(normalized)) s"$key=***"            // 키 이름은 원형 그대로, 값만 가린다
          else pair
        }
      }
      .mkString("&")
    if (hasPrefix) s"?$masked" else masked
  }

  /** 값이 있으면 Some(문자열), 없거나 비었으면 None — 알림에 칸을 만들지 말지 정하는 데 쓴다. */
  private def optionalScalarText(node: JsonNode): Option[String] = {
    val text = scalarTextOrEmpty(node)
    if (text.isEmpty) None else Some(text)
  }
}
