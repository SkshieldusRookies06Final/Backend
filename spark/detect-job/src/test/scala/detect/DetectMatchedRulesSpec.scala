package detect

import detect.alarm.OpsAlarmSink
import detect.job.DetectJob
import detect.loader.{RuleLoader, RuleRefresher, RuleRowSource}
import detect.matcher.{DetectionId, MatchedRules, MinimalMatcher}
import detect.matcher.MinimalMatcher.RuleMatch
import detect.model.RawRuleRow
import detect.rule.{RuleHashing, RuleSetBuilder}
import detect.runtime.RuleBroadcaster

import java.time.Instant

import scala.collection.JavaConverters._
import scala.collection.mutable

import com.fasterxml.jackson.databind.{JsonNode, ObjectMapper}
import org.apache.spark.sql.{DataFrame, Encoders, Row, SparkSession}
import org.scalatest.BeforeAndAfterAll
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

/**
 * G06b-T-001 — `matched_rules` 조립과 대표 규칙.
 *
 * 차례는 위험 등급 높은 순(P1 → P2 → P3), 같으면 규칙 번호 순이고 맨 앞이 대표 규칙이다(02-3 「걸린 규칙 목록」).
 * 차례 규칙은 `MatchedRules`만으로 보고, 인수조건 행은 로컬 Spark로 배치를 한 번 돌려 본다.
 */
final class DetectMatchedRulesSpec extends AnyFlatSpec with Matchers with BeforeAndAfterAll {

  private val mapper = new ObjectMapper()
  private var spark: SparkSession = _

  override def beforeAll(): Unit = {
    super.beforeAll()
    spark = SparkSession.builder()
      .master("local[2]")
      .appName("G06b-T-001 DetectMatchedRulesSpec")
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

  private def hit(id: String, priority: String, groupName: String = "cloud_account", groupValue: String = "123456789012"): RuleMatch =
    RuleMatch(id, priority, groupName, groupValue, "simple")

  private def row(id: String, priority: String, condition: String, groupBy: String = "cloud_account"): RawRuleRow =
    RawRuleRow(id, "simple", Vector("cloudtrail"), condition, Some("skip"), priority, groupBy,
      Some(Instant.parse("2026-12-22T00:00:00Z")))

  private val RootUse = """{"all": [{"field": "user_type", "op": "equal", "value": "Root"}]}"""
  private val ConsoleLoginRule = """{"all": [{"field": "event_name", "op": "equal", "value": "ConsoleLogin"}]}"""

  private def cloudtrail(eventId: String): String =
    s"""{"event_id": "$eventId", "@timestamp": "2026-12-22T01:00:00Z", "event_count": 1,
       | "ingested_at": "2026-12-22T01:00:02Z", "source_type": "cloudtrail", "host": "aws", "message": "로그인",
       | "raw": "{}", "user_type": "Root", "event_name": "ConsoleLogin", "user": "root",
       | "cloud_account": "123456789012", "src_ip": "203.0.113.9"}""".stripMargin

  private def alertOf(rows: Vector[RawRuleRow], event: String): JsonNode =
    mapper.readTree(MinimalMatcher.alertJson(MinimalMatcher.evaluate(RuleSetBuilder.fromRows(rows), event).right.get).get)

  private def fieldNames(node: JsonNode): Vector[String] = node.fieldNames().asScala.toVector

  // ---------------------------------------------------------------------------
  // 1. 차례와 대표 규칙
  // ---------------------------------------------------------------------------

  "걸린 규칙의 차례" should "위험 등급 높은 순이고, 같으면 규칙 번호 순이다" in {
    val hits = Vector(hit("R-001", "P3"), hit("R-009", "P1"), hit("R-003", "P2"), hit("R-002", "P1"))
    MatchedRules.ordered(hits).map(m => m.ruleId -> m.priority) shouldBe Vector(
      "R-002" -> "P1", "R-009" -> "P1", "R-003" -> "P2", "R-001" -> "P3"
    )
  }

  it should "들어온 순서와 상관없이 늘 같다(결정성)" in {
    val hits     = Vector(hit("R-001", "P3"), hit("R-009", "P1"), hit("R-003", "P2"), hit("R-002", "P1"))
    val expected = MatchedRules.ordered(hits)
    hits.permutations.foreach(p => MatchedRules.ordered(p) shouldBe expected)
  }

  "대표 규칙" should "차례의 맨 앞이고, 걸린 규칙이 없으면 없다" in {
    MatchedRules.representative(Vector(hit("R-001", "P2"), hit("R-007", "P1"))).map(_.ruleId) shouldBe Some("R-007")
    MatchedRules.representative(Vector.empty) shouldBe None
  }

  // ---------------------------------------------------------------------------
  // 2. 탐지 결과의 모양
  // ---------------------------------------------------------------------------

  "탐지 결과" should "이벤트당 한 건이고, 상위 rule_id · priority · group 과 메시지 키가 대표 규칙의 것이다" in {
    // 번호가 작은 R-000(P2)보다 R-002(P1)가 앞선다 — 번호 순이 아니라 위험 등급 순이다
    val rows = Vector(row("R-000", "P2", ConsoleLoginRule, groupBy = "src_ip"), row("R-002", "P1", RootUse))
    val set  = RuleSetBuilder.fromRows(rows)

    val outcome = MinimalMatcher.detect(set, cloudtrail("e-1"), 0L)
    val alert   = mapper.readTree(outcome.alert.get)

    alert.get("rule_id").asText() shouldBe "R-002"
    alert.get("priority").asText() shouldBe "P1"
    alert.get("group").get("cloud_account").asText() shouldBe "123456789012"
    outcome.alertKey shouldBe Some("R-002|123456789012")
    outcome.matched.map(_.ruleId) shouldBe Seq("R-002", "R-000")   // UDF 결과도 같은 차례
  }

  "matched_rules 항목" should "rule_id · priority · group 셋뿐이고(rule_name 없음), group 은 {그룹 키 필드: 값}이다" in {
    val alert = alertOf(Vector(row("R-000", "P2", ConsoleLoginRule, groupBy = "src_ip"), row("R-002", "P1", RootUse)), cloudtrail("e-2"))

    val items = alert.get("matched_rules").elements().asScala.toVector
    items.map(_.get("rule_id").asText()) shouldBe Vector("R-002", "R-000")
    items.foreach(item => fieldNames(item) shouldBe Vector("rule_id", "priority", "group"))
    items(0).get("group").toString shouldBe """{"cloud_account":"123456789012"}"""
    items(1).get("group").toString shouldBe """{"src_ip":"203.0.113.9"}"""
    alert.get("group") shouldBe items(0).get("group")                // 상위 group = 대표 규칙의 group
  }

  it should "그룹 키 값이 비어도 키는 남긴다" in {
    val event = cloudtrail("e-3").replace("\"cloud_account\": \"123456789012\"", "\"cloud_account\": \"\"")
    val alert = alertOf(Vector(row("R-002", "P1", RootUse)), event)
    alert.get("group").toString shouldBe """{"cloud_account":""}"""
  }

  "detection_id" should "차례(위험 등급 순)와 상관없이 규칙 번호 오름차순으로 계산한다" in {
    val alert = alertOf(Vector(row("R-000", "P2", ConsoleLoginRule, groupBy = "src_ip"), row("R-002", "P1", RootUse)), cloudtrail("e-4"))
    alert.get("detection_id").asText() shouldBe DetectionId.forEvent("e-4", Vector("R-000", "R-002"))
    alert.get("detection_id").asText() shouldBe RuleHashing.sha256Hex("e-4|R-000,R-002")
  }

  // ---------------------------------------------------------------------------
  // 3. [수용 기준] — 로컬 Spark로 배치 한 번
  // ---------------------------------------------------------------------------

  private final class FixedRules(rows: Vector[RawRuleRow]) extends RuleRowSource {
    override def readRows(): Seq[RawRuleRow] = rows
    override def describe: String           = "고정 규칙(테스트)"
  }

  private def runBatch(rows: Vector[RawRuleRow], events: Seq[String]): (Vector[(String, String)], Vector[String]) = {
    implicit val encoder = Encoders.STRING
    val loader      = new RuleLoader(new FixedRules(rows), new OpsAlarmSink.TestLog)
    val broadcaster = new RuleBroadcaster(spark)
    val alerts      = mutable.ArrayBuffer.empty[(String, String)]
    val dlq         = mutable.ArrayBuffer.empty[String]
    val write: DetectJob.AlertWrite  = (df: DataFrame, _: Long) => df.collect().foreach((r: Row) => alerts += (r.getString(0) -> r.getString(1)))
    val writeDlq: DetectJob.DlqWrite = (df: DataFrame, _: Long) => df.collect().foreach((r: Row) => dlq += r.getString(1))
    val rules = new RuleRefresher(loader)
    rules.tick()
    try DetectJob.processBatch(rules, broadcaster, spark.createDataset(events).toDF("json"), 0L, write, writeDlq)
    finally broadcaster.release()
    (alerts.toVector, dlq.toVector)
  }

  "G06b-T-001 [수용 기준]" should "test_detect_multi_rule_one_alert_array — R-002(P1)과 시험용 단건 규칙(P2) 둘에 걸린 이벤트 1건은 탐지 결과 1건 · matched_rules 2항목 · 맨 앞 R-002" in {
    // 시험용 규칙은 번호를 R-002보다 작게 둔다 — 번호 순이었다면 시험용 규칙이 맨 앞에 왔을 것이다
    val rows = Vector(row("R-000", "P2", ConsoleLoginRule, groupBy = "src_ip"), row("R-002", "P1", RootUse))

    val (alerts, dlq) = runBatch(rows, Seq(cloudtrail("e-multi")))

    alerts.size shouldBe 1
    val (key, value) = alerts.head
    val alert        = mapper.readTree(value)
    alert.get("matched_rules").size() shouldBe 2
    alert.get("matched_rules").get(0).get("rule_id").asText() shouldBe "R-002"
    alert.get("rule_id").asText() shouldBe "R-002"
    alert.get("priority").asText() shouldBe "P1"
    key shouldBe "R-002|123456789012"
    dlq shouldBe empty
  }
}
