package detect

import detect.alarm.OpsAlarmSink
import detect.job.DetectJob
import detect.loader.{RuleLoader, RuleRefresher, RuleRowSource}
import detect.matcher.MinimalMatcher
import detect.model.RawRuleRow
import detect.rule.RuleSetBuilder
import detect.runtime.RuleBroadcaster

import java.time.Instant

import scala.collection.mutable

import com.fasterxml.jackson.databind.ObjectMapper
import com.fasterxml.jackson.databind.node.ObjectNode
import org.apache.spark.sql.{DataFrame, Encoders, Row, SparkSession}
import org.scalatest.BeforeAndAfterAll
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

/**
 * G06a-T-004 — 평가 오류를 정규화 후 DLQ로(`RULE_ERROR`).
 *
 * 평가 UDF는 오류 · 사유를 결과 칸으로만 내고(부수효과 없음), `foreachBatch`의 `processBatch`가 그 칸을 보고
 * `alerts.new`와 DLQ로 갈라 쓴다. DLQ 메시지는 공통 계약대로다 — 값 `{"stage", "reason", "detail", "original"}` 네 칸 · 키 `source_type`.
 */
final class DetectRuleErrorSpec extends AnyFlatSpec with Matchers with BeforeAndAfterAll {

  private val mapper = new ObjectMapper()
  private var spark: SparkSession = _

  override def beforeAll(): Unit = {
    super.beforeAll()
    spark = SparkSession.builder()
      .master("local[2]")
      .appName("G06a-T-004 DetectRuleErrorSpec")
      .config("spark.ui.enabled", "false")
      .config("spark.sql.shuffle.partitions", "2")
      .config("spark.driver.host", "127.0.0.1")
      .config("spark.driver.bindAddress", "127.0.0.1")
      .getOrCreate()
    spark.sparkContext.setLogLevel("ERROR")
  }

  override def afterAll(): Unit = try { if (spark != null) spark.stop() } finally super.afterAll()

  /** R-004 모양 — 조건이 `raw`를 보는 규칙(G-16). */
  private val RawRule = RawRuleRow(
    "R-004", "simple", Vector("cloudtrail"),
    """{"all": [
      |  {"field": "event_name", "op": "equal", "value": "AttachUserPolicy"},
      |  {"field": "raw.requestParameters.policyArn", "op": "equal", "value": "arn:aws:iam::aws:policy/AdministratorAccess"}
      |]}""".stripMargin,
    Some("skip"), "P1", "user", Some(Instant.parse("2026-12-17T00:00:00Z")))

  /** `contains`(문자열용)를 거는 규칙 — 값이 목록이면 타입이 맞지 않는다. */
  private val ContainsRule = RawRuleRow(
    "R-005", "simple", Vector("cloudtrail"),
    """{"all": [{"field": "user", "op": "contains", "value": "admin"}]}""",
    Some("skip"), "P2", "user", Some(Instant.parse("2026-12-17T00:00:00Z")))

  private def event(eventId: String)(extra: ObjectNode => Unit): String = {
    val node = mapper.createObjectNode()
    node.put("event_id", eventId)
    node.put("@timestamp", "2026-12-17T00:05:00Z")
    node.put("event_count", 1)
    node.put("ingested_at", "2026-12-17T00:05:02Z")
    node.put("source_type", "cloudtrail")
    node.put("host", "acct-111122223333")
    node.put("message", "이벤트 한 줄")
    node.put("user", s"user-$eventId")
    node.put("event_name", "AttachUserPolicy")
    extra(node)
    mapper.writeValueAsString(node)
  }

  private val goodRaw   = """{"eventName": "AttachUserPolicy", "requestParameters": {"userName": "kim", "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}}"""
  private def good(id: String)   = event(id)(_.put("raw", goodRaw))
  private def badRaw(id: String) = event(id)(_.put("raw", "AttachUserPolicy kim AdministratorAccess")) // JSON이 아니다

  private final class FixedRules(rows: Vector[RawRuleRow]) extends RuleRowSource {
    override def readRows(): Seq[RawRuleRow] = rows
    override def describe: String           = "고정 규칙(테스트)"
  }

  /** 배치 하나를 돌리고 `alerts.new` · DLQ에 쓸 (key, value)를 모은다. */
  private def runBatch(rows: Vector[RawRuleRow], events: Seq[String]): (Vector[(String, String)], Vector[(String, String)]) = {
    implicit val encoder = Encoders.STRING
    val loader      = new RuleLoader(new FixedRules(rows), new OpsAlarmSink.TestLog)
    val broadcaster = new RuleBroadcaster(spark)
    val alerts      = mutable.ArrayBuffer.empty[(String, String)]
    val dlq         = mutable.ArrayBuffer.empty[(String, String)]
    val write: DetectJob.AlertWrite  = (df: DataFrame, _: Long) => df.collect().foreach((r: Row) => alerts += ((r.getString(0), r.getString(1))))
    val writeDlq: DetectJob.DlqWrite = (df: DataFrame, _: Long) => df.collect().foreach((r: Row) => dlq += ((r.getString(0), r.getString(1))))
    try DetectJob.processBatch({ val rules = new RuleRefresher(loader); rules.tick(); rules }, broadcaster, spark.createDataset(events).toDF("json"), 0L, write, writeDlq)
    finally broadcaster.release()
    (alerts.toVector, dlq.toVector)
  }

  private def fieldNames(json: String): Vector[String] = {
    val it  = mapper.readTree(json).fieldNames()
    val out = Vector.newBuilder[String]
    while (it.hasNext) out += it.next()
    out.result()
  }

  // ---------------------------------------------------------------------------
  // 1. [수용 기준]
  // ---------------------------------------------------------------------------

  "G06a-T-004 [수용 기준]" should "test_detect_rule_error_goes_to_dlq — raw 가 JSON이 아닌 이벤트 1건 + 정상 1건 → DLQ 1건 RULE_ERROR · 정상 알림 1건" in {
    val broken = badRaw("e-broken")
    val (alerts, dlq) = runBatch(Vector(RawRule), Seq(broken, good("e-good")))

    dlq.size shouldBe 1
    val (key, value) = dlq.head
    key shouldBe "cloudtrail"                                         // 키 = 로그 소스 값
    val message = mapper.readTree(value)
    message.get("stage").asText() shouldBe "detect"
    message.get("reason").asText() shouldBe "RULE_ERROR"
    message.get("detail").asText() should startWith("R-004: ")        // 어느 규칙이 왜 실패했는지
    message.get("original").asText() shouldBe broken                  // 받은 이벤트 문자열 그대로

    alerts.size shouldBe 1                                            // 같은 배치의 정상 이벤트는 계속 처리된다
    mapper.readTree(alerts.head._2).get("rule_id").asText() shouldBe "R-004"
  }

  // ---------------------------------------------------------------------------
  // 2. DLQ 형식 · 다음 이벤트 계속
  // ---------------------------------------------------------------------------

  "DLQ 메시지" should "값은 stage · reason · detail · original 네 칸뿐이고 original 은 JSON으로 풀지 않은 문자열이다" in {
    val broken = badRaw("e1")
    val (_, dlq) = runBatch(Vector(RawRule), Seq(broken))
    fieldNames(dlq.head._2) shouldBe Vector("stage", "reason", "detail", "original")
    mapper.readTree(dlq.head._2).get("original").isTextual shouldBe true
  }

  it should "타입이 맞지 않는 값도 RULE_ERROR 로 보낸다(필드는 있으나 연산자에 안 맞음)" in {
    val listUser = event("e1") { n => n.put("raw", goodRaw); n.putArray("user").add("admin-kim") }
    val (alerts, dlq) = runBatch(Vector(ContainsRule), Seq(listUser))
    alerts shouldBe empty
    dlq.size shouldBe 1
    mapper.readTree(dlq.head._2).get("original").asText() shouldBe listUser
  }

  it should "규칙 여럿이 오류면 detail 에 실패한 규칙을 모두 적는다" in {
    val both = event("e1") { n => n.put("raw", "not json"); n.putArray("user").add("admin-kim") } // R-004 · R-005 둘 다 오류
    val (_, dlq) = runBatch(Vector(RawRule, ContainsRule), Seq(both))
    dlq.size shouldBe 1
    val detail = mapper.readTree(dlq.head._2).get("detail").asText()
    detail should include("R-004: ")
    detail should include("R-005: ")
  }

  it should "오류 난 이벤트 뒤의 이벤트도 대어 본다(멈추지 않는다)" in {
    val (alerts, dlq) = runBatch(Vector(RawRule), Seq(badRaw("e1"), good("e2"), badRaw("e3"), good("e4")))
    dlq.size shouldBe 2
    alerts.size shouldBe 2
  }

  it should "한 규칙은 걸리고 다른 규칙은 오류면, 알림도 내고 DLQ에도 남긴다" in {
    val both = event("e1") { n => n.put("raw", goodRaw); n.putArray("user").add("admin-kim") } // R-004 맞음 · R-005 오류
    val (alerts, dlq) = runBatch(Vector(RawRule, ContainsRule), Seq(both))
    alerts.size shouldBe 1
    dlq.size shouldBe 1
  }

  // ---------------------------------------------------------------------------
  // 3. DLQ로 보내지 않는 것
  // ---------------------------------------------------------------------------

  "DLQ로 보내지 않는 것" should "규칙에 안 걸린 이벤트 · on_missing 으로 건너뛴 이벤트" in {
    val notMatched = event("e1") { n => n.put("event_name", "ListUsers"); n.put("raw", "not json") } // 앞줄에서 멈춰 raw를 읽지 않는다
    val missingRaw = event("e2")(_ => ())                                                             // raw 없음 → skip
    val (alerts, dlq) = runBatch(Vector(RawRule), Seq(notMatched, missingRaw))
    alerts shouldBe empty
    dlq shouldBe empty
  }

  it should "raw 파싱 실패를 on_missing 으로 건너뛰지 않는다" in {
    val set = RuleSetBuilder.fromRows(Vector(RawRule))
    val evaluation = MinimalMatcher.evaluate(set, badRaw("e1")).right.get
    evaluation.skipped shouldBe empty
    evaluation.failed.map(_.ruleId) shouldBe Vector("R-004")
  }

  // ---------------------------------------------------------------------------
  // 4. 평가 UDF의 결과 칸 — 순수 · 결정적
  // ---------------------------------------------------------------------------

  "평가 결과" should "오류 · 사유를 칸으로 내고, 같은 입력이면 같은 답이다" in {
    val set   = RuleSetBuilder.fromRows(Vector(RawRule))
    val first = MinimalMatcher.detect(set, badRaw("e1"), 1765929600000L)
    first.alert shouldBe None
    first.ruleError.get should include("R-004")
    first.ruleError.get should include("JSON")
    MinimalMatcher.detect(set, badRaw("e1"), 1765929600000L) shouldBe first

    val ok = MinimalMatcher.detect(set, good("e2"), 1765929600000L)
    ok.ruleError shouldBe None
    ok.matched.map(_.ruleId) shouldBe Vector("R-004")
    mapper.readTree(ok.alert.get).get("detected_at").asText() shouldBe "2025-12-17T00:00:00Z" // 시각은 밖에서 받은 값 그대로
  }

  it should "이벤트 자체를 읽을 수 없으면 버리지 않고 오류로 돌린다" in {
    val set = RuleSetBuilder.fromRows(Vector(RawRule))
    MinimalMatcher.detect(set, "{not json", 0L).ruleError.isDefined shouldBe true
    MinimalMatcher.detect(set, """{"source_type": "cloudtrail"}""", 0L).ruleError.isDefined shouldBe true // event_id 없음
  }

  // ---------------------------------------------------------------------------
  // 5. 예상 못 한 예외 · source_type — 배치를 멈추지도, 조용히 버리지도 않는다
  // ---------------------------------------------------------------------------

  /** `http_status`를 보는 규칙 — 문법은 맞지만 십진수로 바꿀 수 없는 숫자(1e999)를 만나면 평가 중에 예외가 난다. */
  private val StatusRule = RawRuleRow(
    "R-006", "simple", Vector("cloudtrail"),
    """{"all": [{"field": "http_status", "op": "equal", "value": 200}]}""",
    Some("skip"), "P1", "user", Some(Instant.parse("2026-12-17T00:00:00Z")))

  /** JSON 끝에 칸 하나를 글자 그대로 붙인다(ObjectMapper로는 1e999를 쓸 수 없다). */
  private def withField(json: String, field: String): String = json.dropRight(1) + s", $field}"

  "예상 못 한 예외" should "그 규칙만 오류로 남기고, 다른 규칙의 알림과 같은 배치의 정상 이벤트는 그대로 처리한다" in {
    val poison = withField(good("e-poison"), "\"http_status\": 1e999")     // R-004 맞음 · R-006 예외
    val (alerts, dlq) = runBatch(Vector(RawRule, StatusRule), Seq(poison, good("e-good")))

    alerts.map(_._1).toSet shouldBe Set("R-004|user-e-poison", "R-004|user-e-good")
    dlq.size shouldBe 1
    dlq.head._1 shouldBe "cloudtrail"
    val message = mapper.readTree(dlq.head._2)
    message.get("reason").asText() shouldBe "RULE_ERROR"
    message.get("original").asText() shouldBe poison
  }

  it should "규칙 밖(이벤트의 공통 칸)에서 나도 그 이벤트만 DLQ로 보낸다" in {
    val poison = """{"event_id": 1e999, "source_type": "cloudtrail"}"""
    val (alerts, dlq) = runBatch(Vector(RawRule), Seq(poison, good("e-good")))

    alerts.size shouldBe 1
    dlq.size shouldBe 1
    mapper.readTree(dlq.head._2).get("original").asText() shouldBe poison
  }

  "source_type" should "없거나 허용 값이 아니면 조용히 버리지 않고 DLQ로 보낸다" in {
    val unknown = event("e-unknown") { n => n.put("raw", goodRaw); n.put("source_type", "CLOUDTRAIL") }  // 대소문자가 다르다
    val missing = event("e-missing") { n => n.put("raw", goodRaw); n.remove("source_type") }
    val (alerts, dlq) = runBatch(Vector(RawRule), Seq(unknown, missing, good("e-good")))

    alerts.size shouldBe 1
    dlq.map(d => mapper.readTree(d._2).get("original").asText()).toSet shouldBe Set(unknown, missing)
  }

  it should "허용 값이면 그 로그를 보는 규칙이 없어도 정상이다(DLQ로 보내지 않는다)" in {
    val web = event("e-web")(_.put("source_type", "web"))
    val (alerts, dlq) = runBatch(Vector(RawRule), Seq(web))
    alerts shouldBe empty
    dlq shouldBe empty
  }

  // ---------------------------------------------------------------------------
  // 6. Kafka 키 — UDF가 만든 값을 그대로 쓴다(알림 JSON · 원본 이벤트를 다시 파싱하지 않는다)
  // ---------------------------------------------------------------------------

  "Kafka 키" should "알림 키는 `대표 규칙 번호|그룹 값`이고, 알림 JSON의 rule_id · group 값과 같다" in {
    val (alerts, _) = runBatch(Vector(RawRule), Seq(good("e-key")))

    alerts.size shouldBe 1
    val (key, value) = alerts.head
    key shouldBe "R-004|user-e-key"                                   // RawRule 의 group_by = user
    val alert = mapper.readTree(value)
    key shouldBe alert.get("rule_id").asText() + "|" + alert.get("group").get("value").asText()
  }

  it should "event_id 가 없어 대조하지 못한 이벤트도 DLQ 키는 source_type 이다" in {
    val noEventId = """{"source_type": "cloudtrail", "event_name": "AttachUserPolicy"}"""
    val (_, dlq) = runBatch(Vector(RawRule), Seq(noEventId))

    dlq.map(_._1) shouldBe Vector("cloudtrail")
  }

  it should "JSON으로 읽히지 않는 이벤트는 DLQ 키가 없다(null)" in {
    val (_, dlq) = runBatch(Vector(RawRule), Seq("{not json"))

    dlq.size shouldBe 1
    dlq.head._1 shouldBe null
    val message = mapper.readTree(dlq.head._2)
    message.get("detail").asText() should startWith("이벤트를 대조할 수 없다")   // 규칙에 대어 보기 전이라 규칙 번호가 없다
    message.get("original").asText() shouldBe "{not json"
  }
}
