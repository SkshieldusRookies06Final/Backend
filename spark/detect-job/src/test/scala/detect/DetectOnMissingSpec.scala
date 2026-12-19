package detect

import detect.alarm.AlarmSink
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
 * G06a-T-003 — 결측 필드 처리(`on_missing`).
 *
 * 조건이 보는 필드가 이벤트에 없으면(또는 JSON `null`이면) 그 규칙 행의 `on_missing`(= `skip`, 미지정도 `skip`)대로
 * 그 규칙을 건너뛴다. 알림도 DLQ도 없다. 평가 오류(타입이 안 맞음 → DLQ)와 섞지 않는다.
 */
final class DetectOnMissingSpec extends AnyFlatSpec with Matchers with BeforeAndAfterAll {

  private val mapper = new ObjectMapper()
  private var spark: SparkSession = _

  override def beforeAll(): Unit = {
    super.beforeAll()
    spark = SparkSession.builder()
      .master("local[2]")
      .appName("G06a-T-003 DetectOnMissingSpec")
      .config("spark.ui.enabled", "false")
      .config("spark.sql.shuffle.partitions", "2")
      .config("spark.driver.host", "127.0.0.1")
      .config("spark.driver.bindAddress", "127.0.0.1")
      .getOrCreate()
    spark.sparkContext.setLogLevel("ERROR")
  }

  override def afterAll(): Unit = try { if (spark != null) spark.stop() } finally super.afterAll()

  private val RootCondition = """{"all": [{"field": "user_type", "op": "equal", "value": "Root"}]}"""

  private def row(id: String, onMissing: Option[String], condition: String = RootCondition): RawRuleRow =
    RawRuleRow(id, "simple", Vector("cloudtrail"), condition, onMissing, "P1", "cloud_account",
      Some(Instant.parse("2026-12-17T00:00:00Z")))

  private def event(eventId: String)(extra: ObjectNode => Unit): String = {
    val node = mapper.createObjectNode()
    node.put("event_id", eventId)
    node.put("@timestamp", "2026-12-17T00:05:00Z")
    node.put("event_count", 1)
    node.put("ingested_at", "2026-12-17T00:05:02Z")
    node.put("source_type", "cloudtrail")
    node.put("host", "acct-111122223333")
    node.put("message", "이벤트 한 줄")
    node.put("raw", "{}")
    extra(node)
    mapper.writeValueAsString(node)
  }

  // ---------------------------------------------------------------------------
  // 1. on_missing 값
  // ---------------------------------------------------------------------------

  "on_missing" should "비어 있으면 skip 으로 읽는다" in {
    val set = RuleSetBuilder.fromRows(Vector(row("R-201", None), row("R-202", Some("  "))))
    set.rules.map(r => r.id -> r.onMissing) shouldBe Vector("R-201" -> "skip", "R-202" -> "skip")
  }

  it should "skip 을 적으면 skip 이다" in {
    RuleSetBuilder.fromRows(Vector(row("R-203", Some("skip")))).rules.map(_.onMissing) shouldBe Vector("skip")
  }

  it should "지원하지 않는 값(error 등)은 형식 틀린 규칙 행으로 그 규칙만 뺀다" in {
    val set = RuleSetBuilder.fromRows(Vector(row("R-204", Some("skip")), row("R-205", Some("error")), row("R-206", Some("alert"))))
    set.rules.map(_.id) shouldBe Vector("R-204")
    set.rejected.map(_.id) shouldBe Vector("R-205", "R-206")
    set.rejected.flatMap(_.reasons).mkString(" ") should include("on_missing")
  }

  // ---------------------------------------------------------------------------
  // 2. 필드가 없을 때 — 건너뛴다(알림 없음 · 오류 아님)
  // ---------------------------------------------------------------------------

  "필드 없음" should "필드가 이벤트에 없으면 그 규칙을 건너뛴다" in {
    val set = RuleSetBuilder.fromRows(Vector(row("R-211", None)))
    val evaluation = MinimalMatcher.evaluate(set, event("e1")(_ => ())).right.get
    evaluation.skipped shouldBe Vector("R-211")
    evaluation.matched shouldBe empty
    evaluation.failed shouldBe empty
  }

  it should "값이 JSON null 이어도 없는 것으로 본다(Spark가 null을 그대로 넘겨도 안전하다)" in {
    val set = RuleSetBuilder.fromRows(Vector(row("R-212", Some("skip"))))
    val evaluation = MinimalMatcher.evaluate(set, event("e1")(_.putNull("user_type"))).right.get
    evaluation.skipped shouldBe Vector("R-212")
    evaluation.failed shouldBe empty
  }

  it should "여러 줄 가운데 한 줄의 필드가 없으면, 다른 줄이 맞아도 그 규칙을 건너뛴다" in {
    val twoLines = """{"all": [{"field": "event_name", "op": "equal", "value": "ConsoleLogin"}, {"field": "action", "op": "equal", "value": "failure"}]}"""
    val set = RuleSetBuilder.fromRows(Vector(row("R-213", None, twoLines)))
    val evaluation = MinimalMatcher.evaluate(set, event("e1")(_.put("event_name", "ConsoleLogin"))).right.get // action 없음
    evaluation.skipped shouldBe Vector("R-213")
    evaluation.matched shouldBe empty
  }

  it should "raw 안쪽 경로가 중간에 끊겨도 필드 없음이다(raw 가 JSON으로 읽히지 않는 것과 다르다)" in {
    val rawPath = """{"all": [{"field": "raw.requestParameters.policyArn", "op": "equal", "value": "arn:aws:iam::aws:policy/AdministratorAccess"}]}"""
    val set = RuleSetBuilder.fromRows(Vector(row("R-214", None, rawPath)))
    val evaluation = MinimalMatcher.evaluate(set, event("e1")(_.put("raw", """{"eventName": "ListUsers"}"""))).right.get
    evaluation.skipped shouldBe Vector("R-214")
    evaluation.failed shouldBe empty
  }

  it should "필드 없음과 평가 오류를 섞지 않는다 — 타입이 안 맞으면 skip 이 아니라 오류다" in {
    val set = RuleSetBuilder.fromRows(Vector(row("R-215", None)))
    val evaluation = MinimalMatcher.evaluate(set, event("e1")(_.putArray("user_type").add("Root"))).right.get
    evaluation.skipped shouldBe empty
    evaluation.failed.map(_.ruleId) shouldBe Vector("R-215")
  }

  it should "건너뛴 규칙이 있어도 다른 규칙은 그대로 대어 본다" in {
    val actionRule = """{"all": [{"field": "action", "op": "equal", "value": "failure"}]}"""
    val set = RuleSetBuilder.fromRows(Vector(row("R-216", None), row("R-217", None, actionRule)))
    val evaluation = MinimalMatcher.evaluate(set, event("e1")(_.put("action", "failure"))).right.get
    evaluation.skipped shouldBe Vector("R-216")
    evaluation.matched.map(_.ruleId) shouldBe Vector("R-217")
  }

  // ---------------------------------------------------------------------------
  // 3. [수용 기준] — 로컬 Spark로 배치 한 번
  // ---------------------------------------------------------------------------

  private final class FixedRules(rows: Vector[RawRuleRow]) extends RuleRowSource {
    override def readRows(): Seq[RawRuleRow] = rows
    override def describe: String           = "고정 규칙(테스트)"
  }

  "G06a-T-003 [수용 기준]" should "test_detect_on_missing_skip — 조건 필드가 없는 이벤트 1건 · on_missing skip → 알림 0건 · DLQ 0건" in {
    implicit val encoder = Encoders.STRING
    val loader      = new RuleLoader(new FixedRules(Vector(row("R-002", Some("skip")))), new AlarmSink.TestLog)
    val broadcaster = new RuleBroadcaster(spark)
    val alerts      = mutable.ArrayBuffer.empty[String]
    val dlq         = mutable.ArrayBuffer.empty[String]
    val write: DetectJob.AlertWrite  = (df: DataFrame, _: Long) => df.collect().foreach((r: Row) => alerts += r.getString(1))
    val writeDlq: DetectJob.DlqWrite = (df: DataFrame, _: Long) => df.collect().foreach((r: Row) => dlq += r.getString(1))
    val noUserType = event("e-missing")(_.put("event_name", "ListBuckets")) // user_type 없음

    try DetectJob.processBatch({ val rules = new RuleRefresher(loader, 60000L); rules.tick(); rules }, broadcaster, spark.createDataset(Seq(noUserType)).toDF("json"), 0L, write, writeDlq)
    finally broadcaster.release()

    alerts shouldBe empty
    dlq shouldBe empty
  }
}
