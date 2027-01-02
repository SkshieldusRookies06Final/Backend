package detect

import detect.alarm.OpsAlarmSink
import detect.job.DetectJob
import detect.loader.{RuleLoader, RuleRefresher, RuleRowSource}
import detect.matcher.DetectionId
import detect.model.RawRuleRow
import detect.runtime.RuleBroadcaster

import java.nio.file.Files
import java.time.Instant

import scala.collection.mutable

import com.fasterxml.jackson.databind.ObjectMapper
import org.apache.spark.sql.{DataFrame, Encoder, Encoders, Row, SQLContext, SparkSession}
import org.apache.spark.sql.execution.streaming.MemoryStream
import org.scalatest.BeforeAndAfterAll
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

/**
 * G06b-T-002 — `detection_id` 계산(결정적 해시).
 *
 * 바이트 형식은 `DetectionId`만으로 보고, 인수조건 행은 스트리밍 질의를 새 체크포인트로 다시 띄워 본다.
 * Kafka 대신 메모리 스트림을 쓴다 — 체크포인트와 배치는 진짜 Spark 스트리밍의 것이다.
 */
final class DetectionIdSpec extends AnyFlatSpec with Matchers with BeforeAndAfterAll {

  private val mapper = new ObjectMapper()
  private var spark: SparkSession = _

  override def beforeAll(): Unit = {
    super.beforeAll()
    spark = SparkSession.builder()
      .master("local[2]")
      .appName("G06b-T-002 DetectionIdSpec")
      .config("spark.ui.enabled", "false")
      .config("spark.sql.shuffle.partitions", "2")
      .config("spark.driver.host", "127.0.0.1")
      .config("spark.driver.bindAddress", "127.0.0.1")
      .getOrCreate()
    spark.sparkContext.setLogLevel("ERROR")
  }

  override def afterAll(): Unit = try { if (spark != null) spark.stop() } finally super.afterAll()

  // ---------------------------------------------------------------------------
  // 1. 바이트 형식
  // ---------------------------------------------------------------------------

  "DetectionId" should "event_id | 규칙 번호들(, 연결)의 SHA-256 소문자 16진수 64자다" in {
    // 기대 값은 코드 밖에서 구했다: printf '%s' 'evt-1|R-002,R-003' | sha256sum
    DetectionId.forEvent("evt-1", Seq("R-002", "R-003")) shouldBe
      "caf8e30fef671319ca6310df27006a1c28a27a0d32899820cb80fe275df00866"
    DetectionId.forEvent("evt-1", Seq("R-002")) should fullyMatch regex "[0-9a-f]{64}"
  }

  it should "글자를 UTF-8 바이트로 바꿔 계산한다(실행 환경의 기본 문자셋과 상관없다)" in {
    // printf '%s' '이벤트|R-002' | sha256sum (UTF-8)
    DetectionId.forEvent("이벤트", Seq("R-002")) shouldBe
      "1c4dffcb0d06d6919a9af038e6bdd5ab7af18854db49c767a1712b5aa253fe79"
  }

  it should "규칙 번호를 어떤 차례로 넘겨도 같은 값이다(오름차순으로 정렬해 넣는다)" in {
    val ids      = Vector("R-002", "R-000", "R-017")
    val expected = DetectionId.forEvent("evt-1", ids.sorted)
    ids.permutations.foreach(p => DetectionId.forEvent("evt-1", p) shouldBe expected)
  }

  it should "이벤트나 규칙 조합이 다르면 다른 값이다" in {
    val base = DetectionId.forEvent("evt-1", Seq("R-002"))
    DetectionId.forEvent("evt-2", Seq("R-002")) should not be base
    DetectionId.forEvent("evt-1", Seq("R-002", "R-003")) should not be base
  }

  // ---------------------------------------------------------------------------
  // 2. [수용 기준] — 스트리밍 질의를 두 번 띄운다
  // ---------------------------------------------------------------------------

  private val RootRule = RawRuleRow(
    "R-002", "simple", Vector("cloudtrail"),
    """{"all": [{"field": "user_type", "op": "equal", "value": "Root"}]}""",
    Some("skip"), "P1", "cloud_account", Some(Instant.parse("2026-12-29T00:00:00Z")))

  private def rootUse(eventId: String): String =
    s"""{"event_id": "$eventId", "@timestamp": "2026-12-29T01:00:00Z", "event_count": 1,
       | "ingested_at": "2026-12-29T01:00:02Z", "source_type": "cloudtrail", "host": "aws", "message": "루트 사용",
       | "raw": "{}", "user_type": "Root", "cloud_account": "123456789012"}""".stripMargin

  private final class FixedRules(rows: Vector[RawRuleRow]) extends RuleRowSource {
    override def readRows(): Seq[RawRuleRow] = rows
    override def describe: String           = "고정 규칙(테스트)"
  }

  /** 탐지 작업을 새로 띄운 것처럼 규칙 로더 · 브로드캐스트 · 체크포인트를 모두 새로 만들어 이벤트를 한 번 흘린다. */
  private def freshJob(events: String*): Vector[String] = {
    implicit val encoder: Encoder[String]   = Encoders.STRING
    implicit val sqlContext: SQLContext     = spark.sqlContext
    val alerts      = mutable.ArrayBuffer.empty[String]
    val write: DetectJob.AlertWrite  = (df: DataFrame, _: Long) => df.collect().foreach((r: Row) => alerts += r.getString(1))
    val writeDlq: DetectJob.DlqWrite = (df: DataFrame, _: Long) => df.collect().foreach((r: Row) => fail(s"DLQ로 갈 것이 없다: $r"))
    val broadcaster = new RuleBroadcaster(spark)
    val rules       = new RuleRefresher(new RuleLoader(new FixedRules(Vector(RootRule)), new OpsAlarmSink.TestLog))
    rules.tick()

    val source = MemoryStream[String]
    source.addData(events: _*)
    val batch: (DataFrame, Long) => Unit =
      (df, id) => { DetectJob.processBatch(rules, broadcaster, df, id, write, writeDlq); () }
    val query = source.toDF().toDF("json").writeStream
      .foreachBatch(batch)
      .option("checkpointLocation", Files.createTempDirectory("g06b-t002-").toString)
      .start()
    try query.processAllAvailable()
    finally { query.stop(); broadcaster.release() }
    alerts.toVector
  }

  private def detectionIds(alerts: Vector[String]): Vector[String] = alerts.map(a => mapper.readTree(a).get("detection_id").asText())

  "G06b-T-002 [수용 기준]" should "test_detect_detection_id_is_deterministic — 체크포인트를 비우고 다시 띄워 같은 이벤트를 넣으면 detection_id가 같고, 다른 이벤트와는 다르다" in {
    val first = detectionIds(freshJob(rootUse("evt-A"), rootUse("evt-B")))
    first.distinct.size shouldBe 2

    val again = detectionIds(freshJob(rootUse("evt-A")))
    again.size shouldBe 1
    first.filter(_ == again.head).size shouldBe 1                      // 처음 둘 가운데 A의 것 하나와만 같다
    again.head shouldBe DetectionId.forEvent("evt-A", Seq("R-002"))    // 그 하나가 B가 아니라 A다
  }
}
