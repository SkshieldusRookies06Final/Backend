package detect

import detect.alarm.OpsAlarmSink
import detect.config.DetectConfig
import detect.job.DetectJob
import detect.loader.{RuleLoader, RuleRefresher, RuleRowSource}
import detect.model.RawRuleRow
import detect.runtime.RuleBroadcaster

import java.nio.file.{Files, Path}
import java.time.Instant

import scala.collection.mutable

import com.fasterxml.jackson.databind.ObjectMapper
import org.apache.spark.sql.{DataFrame, Encoder, Encoders, Row, SQLContext, SparkSession}
import org.apache.spark.sql.execution.streaming.MemoryStream
import org.apache.spark.sql.streaming.StreamingQueryException
import org.scalatest.BeforeAndAfterAll
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

/**
 * G06b-T-004 — 무손실과 중복 허용(`alerts.new` 기준).
 *
 * 탐지는 중복을 지우지 않는다. 같은 `detection_id`로 두 번 나가는 것이 정상이고, 한 번만 저장하는 것은 G-07이다.
 * Kafka 대신 메모리 스트림을 쓴다 — 체크포인트 · 배치 재실행은 진짜 Spark 스트리밍의 것이다.
 */
final class DetectNoLossSpec extends AnyFlatSpec with Matchers with BeforeAndAfterAll {

  private val mapper = new ObjectMapper()
  private var spark: SparkSession = _

  override def beforeAll(): Unit = {
    super.beforeAll()
    spark = SparkSession.builder()
      .master("local[2]")
      .appName("G06b-T-004 DetectNoLossSpec")
      .config("spark.ui.enabled", "false")
      .config("spark.sql.shuffle.partitions", "2")
      .config("spark.driver.host", "127.0.0.1")
      .config("spark.driver.bindAddress", "127.0.0.1")
      .getOrCreate()
    spark.sparkContext.setLogLevel("OFF")   // 일부러 실패시키는 배치의 오류 기록이 결과를 덮지 않게
  }

  override def afterAll(): Unit = try { if (spark != null) spark.stop() } finally super.afterAll()

  // ---------------------------------------------------------------------------
  // 도구
  // ---------------------------------------------------------------------------

  private val RootRule = RawRuleRow(
    "R-002", "simple", Vector("cloudtrail"),
    """{"all": [{"field": "user_type", "op": "equal", "value": "Root"}]}""",
    Some("skip"), "P1", "cloud_account", Some(Instant.parse("2026-12-29T00:00:00Z")))

  private def rootUse(eventId: String, at: String = "2026-12-29T01:00:00Z"): String =
    s"""{"event_id": "$eventId", "@timestamp": "$at", "event_count": 1,
       | "ingested_at": "2026-12-29T01:00:02Z", "source_type": "cloudtrail", "host": "aws", "message": "루트 사용",
       | "raw": "{}", "user_type": "Root", "cloud_account": "123456789012"}""".stripMargin

  /** 규칙은 읽을 수 있지만 평가 오류가 나는 이벤트 — JSON이 아니다. */
  private val Broken = "{잘린 이벤트"

  private final class FixedRules(rows: Vector[RawRuleRow]) extends RuleRowSource {
    override def readRows(): Seq[RawRuleRow] = rows
    override def describe: String           = "고정 규칙(테스트)"
  }

  /** 토픽 둘을 흉내 낸다. `failAlerts` · `failDlq`가 켜져 있으면 쓰기 전에 실패한다(브로커에 닿지 못한 것처럼). */
  private final class Topics {
    val alerts: mutable.ArrayBuffer[String] = mutable.ArrayBuffer.empty
    val dlq: mutable.ArrayBuffer[String]    = mutable.ArrayBuffer.empty
    @volatile var failAlerts = false
    @volatile var failDlq    = false

    val write: DetectJob.AlertWrite = (df: DataFrame, _: Long) => {
      if (failAlerts) throw new RuntimeException("알림 토픽에 쓰지 못했다(시험)")
      df.collect().foreach((r: Row) => alerts += r.getString(1))
    }
    val writeDlq: DetectJob.DlqWrite = (df: DataFrame, _: Long) => {
      if (failDlq) throw new RuntimeException("DLQ에 쓰지 못했다(시험)")
      df.collect().foreach((r: Row) => dlq += r.getString(1))
    }

    def detectionIds: Vector[String] = alerts.map(a => mapper.readTree(a).get("detection_id").asText()).toVector
  }

  private def newSource(events: String*): MemoryStream[String] = {
    implicit val encoder: Encoder[String] = Encoders.STRING
    implicit val sqlContext: SQLContext   = spark.sqlContext
    val source = MemoryStream[String]
    source.addData(events: _*)
    source
  }

  /** 탐지 질의를 띄워 들어온 것을 다 처리하고 끈다. 규칙 로더 · 브로드캐스트는 띄울 때마다 새것이다(재시작). */
  private def runJob(source: MemoryStream[String], checkpoint: Path, topics: Topics): Unit = {
    val broadcaster = new RuleBroadcaster(spark)
    val rules       = new RuleRefresher(new RuleLoader(new FixedRules(Vector(RootRule)), new OpsAlarmSink.TestLog))
    rules.tick()
    val batch: (DataFrame, Long) => Unit =
      (df, id) => { DetectJob.processBatch(rules, broadcaster, df, id, topics.write, topics.writeDlq); () }
    val query = source.toDF().toDF("json").writeStream
      .foreachBatch(batch)
      .option("checkpointLocation", checkpoint.toString)
      .start()
    try query.processAllAvailable()
    finally { query.stop(); broadcaster.release() }
  }

  private def newCheckpoint(): Path = Files.createTempDirectory("g06b-t004-")

  /** 배치 0을 끝냈다는 기록 — Spark는 `foreachBatch`가 성공한 뒤에만 이 파일을 쓴다. */
  private def committed(checkpoint: Path): Boolean = Files.exists(checkpoint.resolve("commits").resolve("0"))

  // ---------------------------------------------------------------------------
  // 1. [수용 기준]
  // ---------------------------------------------------------------------------

  "G06b-T-004 [수용 기준]" should "test_detect_duplicate_event_alerts_once — event_id가 같은 R-002 이벤트 2건 → alerts.new에 detection_id가 같은 탐지 결과 2건" in {
    val topics = new Topics
    runJob(newSource(rootUse("evt-dup"), rootUse("evt-dup")), newCheckpoint(), topics)

    topics.detectionIds.size shouldBe 2                                  // 탐지는 지우지 않는다
    topics.detectionIds.distinct.size shouldBe 1                         // 그래서 G-07이 한 번만 저장할 수 있다
  }

  it should "test_detect_duplicate_in_retried_batch_is_not_lost — 쓰기 전에 실패한 배치를 다시 돌리면 alerts.new에 탐지 결과 1건(유실 없음)" in {
    val (topics, checkpoint) = (new Topics, newCheckpoint())
    val source               = newSource(rootUse("evt-retry"))

    topics.failAlerts = true
    a[StreamingQueryException] should be thrownBy runJob(source, checkpoint, topics)
    topics.alerts.size shouldBe 0
    committed(checkpoint) shouldBe false                                 // 처리하지 못한 배치를 끝냈다고 적지 않는다

    topics.failAlerts = false
    runJob(source, checkpoint, topics)                                   // 같은 체크포인트로 다시 뜬다 — 새 이벤트는 넣지 않았다
    topics.alerts.size shouldBe 1
    committed(checkpoint) shouldBe true
  }

  // ---------------------------------------------------------------------------
  // 2. 무손실 — 처리한 뒤에 커밋한다
  // ---------------------------------------------------------------------------

  "재시작" should "알림을 쓴 뒤 DLQ에서 실패하면 배치를 다시 돌린다 — 알림이 같은 detection_id로 두 번 나가고 DLQ도 남는다" in {
    val (topics, checkpoint) = (new Topics, newCheckpoint())
    val source               = newSource(rootUse("evt-half"), Broken)

    topics.failDlq = true
    a[StreamingQueryException] should be thrownBy runJob(source, checkpoint, topics)
    topics.alerts.size shouldBe 1
    committed(checkpoint) shouldBe false

    topics.failDlq = false
    runJob(source, checkpoint, topics)
    topics.detectionIds.size shouldBe 2
    topics.detectionIds.distinct.size shouldBe 1
    topics.dlq.size shouldBe 1
  }

  it should "끝낸 배치를 다시 돌리지 않고 그다음 이벤트부터 잇는다" in {
    val (topics, checkpoint) = (new Topics, newCheckpoint())
    val source               = newSource(rootUse("evt-1"))
    runJob(source, checkpoint, topics)
    source.addData(rootUse("evt-2"))
    runJob(source, checkpoint, topics)

    topics.detectionIds.size shouldBe 2
    topics.detectionIds.distinct.size shouldBe 2
  }

  "늦게 온 이벤트" should "이벤트 시각이 며칠 전이어도 버리지 않는다(워터마크 없음)" in {
    val topics = new Topics
    runJob(newSource(rootUse("evt-now"), rootUse("evt-old", at = "2026-12-20T01:00:00Z")), newCheckpoint(), topics)
    topics.detectionIds.distinct.size shouldBe 2
  }

  // ---------------------------------------------------------------------------
  // 3. 체크포인트를 두는 곳
  // ---------------------------------------------------------------------------

  "DETECT_CHECKPOINT" should "/tmp 아래면 시작하지 않고, 그 밖의 경로는 그대로 받는다" in {
    val base = Map("DETECT_DLQ_TOPIC" -> "dlq", "DETECT_DB_PASSWORD" -> "pw")
    Seq("/tmp", "/tmp/detect", "file:///tmp/detect").foreach { dir =>
      withClue(dir) {
        val error = the[IllegalArgumentException] thrownBy DetectConfig.fromEnv(base + ("DETECT_CHECKPOINT" -> dir))
        error.getMessage should include("DETECT_CHECKPOINT")
      }
    }
    Seq("/checkpoint/detect", "/tmpfs-data/detect").foreach { dir =>
      DetectConfig.fromEnv(base + ("DETECT_CHECKPOINT" -> dir)).checkpointDir shouldBe dir
    }
  }
}
