package detect

import detect.alarm.OpsAlarmSink
import detect.job.DetectJob
import detect.loader.{RuleLoader, RuleRefresher, RuleRowSource}
import detect.matcher.MinimalMatcher
import detect.model.RawRuleRow
import detect.rule.RuleSetBuilder
import detect.runtime.RuleBroadcaster

import java.time.Instant

import scala.collection.JavaConverters._
import scala.collection.mutable

import com.fasterxml.jackson.databind.{JsonNode, ObjectMapper}
import com.fasterxml.jackson.databind.node.ObjectNode
import org.apache.spark.sql.{DataFrame, Encoder, Encoders, Row, SparkSession}
import org.scalatest.BeforeAndAfterAll
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

/**
 * G06b-T-003 — 탐지 결과 emit(R-002 · `alerts.new`).
 *
 * 로컬 Spark로 배치를 한 번 돌려 `alerts.new`에 쓸 (key, value)를 모아 본다. 필드는 알림 명세(02-3)대로다.
 */
final class DetectEmitSpec extends AnyFlatSpec with Matchers with BeforeAndAfterAll {

  private val mapper = new ObjectMapper()
  private var spark: SparkSession = _

  override def beforeAll(): Unit = {
    super.beforeAll()
    spark = SparkSession.builder()
      .master("local[2]")
      .appName("G06b-T-003 DetectEmitSpec")
      .config("spark.ui.enabled", "false")
      .config("spark.sql.shuffle.partitions", "2")
      .config("spark.driver.host", "127.0.0.1")
      .config("spark.driver.bindAddress", "127.0.0.1")
      .getOrCreate()
    spark.sparkContext.setLogLevel("ERROR")
  }

  override def afterAll(): Unit = try { if (spark != null) spark.stop() } finally super.afterAll()

  // ---------------------------------------------------------------------------
  // 도구
  // ---------------------------------------------------------------------------

  /** R-002 루트 계정 사용(G-16) — cloudtrail · 그룹 키 AWS 계정 · P1. */
  private val RootRule = RawRuleRow(
    "R-002", "simple", Vector("cloudtrail"),
    """{"all": [{"field": "user_type", "op": "equal", "value": "Root"}]}""",
    Some("skip"), "P1", "cloud_account", Some(Instant.parse("2026-12-29T00:00:00Z")))

  /** 웹 규칙 — `url_path`에 admin이 있으면 걸린다. 로그 소스마다 싣는 필드를 견주려고 세 소스를 모두 본다. */
  private val AdminPathRule = RawRuleRow(
    "R-900", "simple", Vector("aws_waf", "web", "cloudtrail"),
    """{"all": [{"field": "url_path", "op": "contains", "value": "/admin"}]}""",
    Some("skip"), "P3", "src_ip", Some(Instant.parse("2026-12-29T00:00:00Z")))

  private def event(eventId: String, sourceType: String)(extra: ObjectNode => Unit): String = {
    val node = mapper.createObjectNode()
    node.put("event_id", eventId)
    node.put("@timestamp", "2026-12-29T01:00:00Z")
    node.put("event_count", 1)
    node.put("ingested_at", "2026-12-29T01:00:02Z")
    node.put("source_type", sourceType)
    node.put("host", "host-1")
    node.put("message", "이벤트 한 줄")
    node.put("raw", "{}")
    node.put("src_ip", "203.0.113.9")
    extra(node)
    mapper.writeValueAsString(node)
  }

  private def rootUse(eventId: String)(extra: ObjectNode => Unit): String =
    event(eventId, "cloudtrail") { n => n.put("user_type", "Root"); n.put("cloud_account", "123456789012"); extra(n) }

  private def request(eventId: String, sourceType: String): String =
    event(eventId, sourceType) { n => n.put("http_method", "GET"); n.put("url_path", "/admin"); n.put("url_query", "page=2") }

  private final class FixedRules(rows: Vector[RawRuleRow]) extends RuleRowSource {
    override def readRows(): Seq[RawRuleRow] = rows
    override def describe: String           = "고정 규칙(테스트)"
  }

  private final case class Emitted(key: String, alert: JsonNode)

  private def runBatch(rows: Vector[RawRuleRow], events: Seq[String], beforeWrite: () => Unit = () => ()): Vector[Emitted] = {
    implicit val encoder: Encoder[String] = Encoders.STRING
    val broadcaster = new RuleBroadcaster(spark)
    val alerts      = mutable.ArrayBuffer.empty[Emitted]
    val write: DetectJob.AlertWrite = (df: DataFrame, _: Long) => {
      beforeWrite()
      df.collect().foreach((r: Row) => alerts += Emitted(r.getString(0), mapper.readTree(r.getString(1))))
    }
    val writeDlq: DetectJob.DlqWrite = (df: DataFrame, _: Long) => df.collect().foreach((r: Row) => fail(s"DLQ로 갈 것이 없다: $r"))
    val rules = new RuleRefresher(new RuleLoader(new FixedRules(rows), new OpsAlarmSink.TestLog))
    rules.tick()
    try DetectJob.processBatch(rules, broadcaster, spark.createDataset(events).toDF("json"), 0L, write, writeDlq)
    finally broadcaster.release()
    alerts.toVector
  }

  private def fieldNames(node: JsonNode): Set[String] = node.fieldNames().asScala.toSet

  private val RequiredFields = Set(
    "detection_id", "rule_id", "engine", "source_type", "priority", "group", "matched_rules", "occurred_at", "detected_at")

  // ---------------------------------------------------------------------------
  // 1. [수용 기준]
  // ---------------------------------------------------------------------------

  "G06b-T-003 [수용 기준]" should "test_detect_r002_root_use_alerts — 루트 계정 cloudtrail 이벤트 1건 → R-002 알림 1건 · P1 · 로그 소스 값 cloudtrail · detection_id 16진수 64자" in {
    val alerts = runBatch(Vector(RootRule), Seq(rootUse("evt-root")(_ => ())))

    alerts.size shouldBe 1
    val alert = alerts.head.alert
    alert.get("rule_id").asText() shouldBe "R-002"
    alert.get("priority").asText() shouldBe "P1"
    alert.get("source_type").asText() shouldBe "cloudtrail"
    alert.get("detection_id").asText() should fullyMatch regex "[0-9a-f]{64}"
    alert.get("group").toString shouldBe """{"cloud_account":"123456789012"}"""
    alerts.head.key shouldBe "R-002|123456789012"                      // 대표 규칙 번호 + 그룹 키 값
  }

  it should "test_detect_blank_group_value_is_kept — 그룹 키 필드(AWS 계정)가 빈 R-002 이벤트 2건 → 탐지 결과 2건 · 둘 다 그룹 키 값이 빈 값" in {
    val events = Seq(
      rootUse("evt-null")(_.putNull("cloud_account")),                   // 정규화는 값이 없는 칸을 null로 채워 보낸다
      rootUse("evt-missing")(_.remove("cloud_account"))
    )
    val alerts = runBatch(Vector(RootRule), events)

    alerts.size shouldBe 2
    alerts.map(_.alert.get("detection_id").asText()).distinct.size shouldBe 2
    alerts.foreach { a =>
      a.alert.get("group").toString shouldBe """{"cloud_account":""}"""  // 키는 남기고 값만 빈다
      a.key shouldBe "R-002|"
    }
  }

  // ---------------------------------------------------------------------------
  // 2. 필드의 모양 (02-3)
  // ---------------------------------------------------------------------------

  "탐지 결과의 필드" should "cloudtrail이면 필수 아홉 개뿐이다 — 근거 이벤트 식별자 · 규칙 이름을 싣지 않는다" in {
    val alert = runBatch(Vector(RootRule), Seq(rootUse("evt-1")(_ => ()))).head.alert
    fieldNames(alert) shouldBe RequiredFields
    alert.get("engine").asText() shouldBe "simple"
    alert.get("occurred_at").asText() shouldBe "2026-12-29T01:00:00Z"    // 근거 이벤트의 @timestamp
  }

  "요청 값 셋" should "aws_waf 이벤트에서만 옮긴다 — 다른 로그 소스는 값이 있어도 싣지 않는다(ADR-167)" in {
    val bySource = runBatch(Vector(AdminPathRule), Seq("aws_waf", "web", "cloudtrail").map(s => request(s"evt-$s", s)))
      .map(a => a.alert.get("source_type").asText() -> a.alert).toMap

    val waf = bySource("aws_waf")
    fieldNames(waf) shouldBe RequiredFields ++ Set("http_method", "url_path", "url_query")
    waf.get("http_method").asText() shouldBe "GET"
    waf.get("url_path").asText() shouldBe "/admin"
    waf.get("url_query").asText() shouldBe "page=2"
    fieldNames(bySource("web")) shouldBe RequiredFields
    fieldNames(bySource("cloudtrail")) shouldBe RequiredFields
  }

  it should "이벤트에 없는 값은 칸도 만들지 않는다" in {
    val noQuery = event("evt-q", "aws_waf") { n => n.put("http_method", "GET"); n.put("url_path", "/admin"); n.putNull("url_query") }
    fieldNames(runBatch(Vector(AdminPathRule), Seq(noQuery)).head.alert) shouldBe RequiredFields ++ Set("http_method", "url_path")
  }

  it should "url_query의 민감한 값은 가려서 싣는다 — 키 이름과 나머지 값은 그대로고, 규칙은 가리기 전 값으로 판정한다" in {
    val tokenRule = AdminPathRule.copy(id = "R-901",
      conditionText = """{"all": [{"field": "url_query", "op": "contains", "value": "s3cret"}]}""")
    val login = event("evt-mask", "aws_waf") { n =>
      n.put("http_method", "GET"); n.put("url_path", "/login")
      n.put("url_query", "q=apple&password=s3cret&Access-Token=abc&email=a@b.c&page=2")
    }
    val alert = runBatch(Vector(tokenRule), Seq(login)).head.alert       // 알림이 나왔다 = 원래 값으로 대조했다
    alert.get("url_query").asText() shouldBe "q=apple&password=***&Access-Token=***&email=***&page=2"
  }

  // ---------------------------------------------------------------------------
  // 3. detected_at — 쓰기 직전의 시각
  // ---------------------------------------------------------------------------

  "detected_at" should "배치를 시작한 때가 아니라 알림 토픽에 쓰기 직전의 시각이다" in {
    var writeStarted: Instant = null
    val alert = runBatch(Vector(RootRule), Seq(rootUse("evt-t")(_ => ())), beforeWrite = { () =>
      Thread.sleep(50)                                                   // 배치 시작과 쓰기 시작을 벌려 놓는다
      writeStarted = Instant.ofEpochMilli(System.currentTimeMillis())
    }).head.alert

    val detectedAt = Instant.parse(alert.get("detected_at").asText())
    detectedAt.isBefore(writeStarted) shouldBe false
    detectedAt.isAfter(Instant.now()) shouldBe false
  }

  it should "평가 결과에는 없고 쓰면서 붙인다 — 나머지 필드는 그대로다" in {
    val evaluated = MinimalMatcher.detect(RuleSetBuilder.fromRows(Vector(RootRule)), rootUse("evt-u")(_ => ())).alert.get
    fieldNames(mapper.readTree(evaluated)) shouldBe RequiredFields - "detected_at"

    val stamped = mapper.readTree(MinimalMatcher.withDetectedAt(evaluated, Instant.parse("2026-12-29T01:00:03.250Z")))
    stamped.get("detected_at").asText() shouldBe "2026-12-29T01:00:03.250Z"
    stamped.asInstanceOf[ObjectNode].without[ObjectNode]("detected_at") shouldBe mapper.readTree(evaluated)
  }
}
