package detect
import detect.alarm.OpsAlarmSink
import detect.config.DbSettings
import detect.job.{BatchOutcome, DetectJob}
import detect.loader.{JdbcRuleRowSource, RefreshResult, RuleLoader, RuleRefresher, RuleRowSource}
import detect.matcher.{DetectionId, MinimalMatcher}
import detect.model.{DetectRule, RawRuleRow, RuleSet}
import detect.rule.{DetectRuleParser, RuleHashing, RuleSetBuilder}
import detect.runtime.{RuleBroadcaster, RuleCommands, RulesChangedWatcher}

import java.lang.reflect.{InvocationHandler, Method, Proxy}
import java.sql.{Connection, Driver, DriverManager, DriverPropertyInfo, SQLException, Timestamp}
import java.time.Instant
import java.util.Properties
import java.util.concurrent.atomic.AtomicReference

import scala.collection.mutable

import com.fasterxml.jackson.databind.ObjectMapper
import org.apache.spark.sql.{DataFrame, Encoders, Row, SparkSession}
import org.scalatest.BeforeAndAfterAll
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers


/**
 * G06a-T-001 단위 테스트 — 규칙 테이블 로딩과 최소 대조.
 *
 * DB가 없어도 도는 것이 이 테스트의 목표다. JDBC 경로는 가짜 커넥션(Proxy)으로,
 * "규칙 행을 더해도 코드를 안 고친다"는 **로컬 Spark**로 확인한다.
 */
final class DetectRuleLoadSpec extends AnyFlatSpec with Matchers with BeforeAndAfterAll {

  private val mapper = new ObjectMapper()

  // ---------------------------------------------------------------------------
  // 로컬 Spark (규칙 행 하나를 더해도 코드를 안 고치는 것을 진짜 Spark로 본다)
  // ---------------------------------------------------------------------------

  private var spark: SparkSession = _

  override def beforeAll(): Unit = {
    super.beforeAll()
    FakeJdbc.install()
    spark = SparkSession
      .builder()
      .master("local[2]")
      .appName("G06a-T-001 DetectRuleLoadSpec")
      .config("spark.ui.enabled", "false")
      .config("spark.sql.shuffle.partitions", "2")
      .config("spark.driver.host", "127.0.0.1")
      .config("spark.driver.bindAddress", "127.0.0.1")
      .getOrCreate()
    spark.sparkContext.setLogLevel("ERROR")
  }

  override def afterAll(): Unit = {
    try {
      if (spark != null) spark.stop()
    } finally {
      FakeJdbc.uninstall()
      super.afterAll()
    }
  }

  // ---------------------------------------------------------------------------
  // 테스트용 값 · 도구
  // ---------------------------------------------------------------------------

  /** 규칙 행 하나 — 탐지 작업이 읽는 여덟 칸(대조 일곱 + `updated_at`)이다. */
  private def ruleRow(
      id: String = "R-002",
      engine: String = "simple",
      sourceTypes: Vector[String] = Vector("cloudtrail"),
      condition: String = """{"all": [{"field": "user_type", "op": "equal", "value": "Root"}]}""",
      onMissing: Option[String] = Some("skip"),
      priority: String = "P1",
      groupBy: String = "cloud_account",
      updatedAt: Option[Instant] = Some(Instant.parse("2026-12-14T08:00:00Z"))
  ): RawRuleRow =
    RawRuleRow(id, engine, sourceTypes, condition, onMissing, priority, groupBy, updatedAt)

  /** 이벤트 하나 — 이벤트 스키마(02-1)의 필수 필드를 채우고 나머지를 더한다. */
  private def eventJson(
      eventId: String,
      fields: (String, String)*
  ): String = {
    val node = mapper.createObjectNode()
    node.put("event_id", eventId)
    node.put("@timestamp", "2026-12-14T08:05:00Z")
    node.put("event_count", 1)
    node.put("ingested_at", "2026-12-14T08:05:02Z")
    node.put("source_type", "cloudtrail")
    node.put("host", "acct-123456789012")
    node.put("message", "이벤트 한 줄")
    node.put("raw", "{}")
    fields.foreach { case (key, value) => node.put(key, value) }
    mapper.writeValueAsString(node)
  }

  /** 메모리 규칙 원본 — 행을 더하고 · 고치고 · 지우고 · 불통을 흉내 낸다. */
  private final class InMemoryRuleSource(initial: Vector[RawRuleRow]) extends RuleRowSource {
    @volatile var rows: Vector[RawRuleRow]      = initial
    @volatile var failure: Option[Throwable]    = None
    @volatile var reads: Int                    = 0

    override def readRows(): Seq[RawRuleRow] = {
      reads += 1
      failure.foreach(throw _)
      rows
    }
    override def describe: String = "메모리 규칙 원본(테스트)"
  }

  private def newLoader(rows: RawRuleRow*): (RuleLoader, InMemoryRuleSource, OpsAlarmSink.TestLog) = {
    val source = new InMemoryRuleSource(rows.toVector)
    val alarms = new OpsAlarmSink.TestLog
    (new RuleLoader(source, alarms), source, alarms)
  }

  private def parsedAlert(json: String) = mapper.readTree(json)

  /** 배치 하나를 돌리고 나온 알림 메시지를 모은다(`alerts.new`에 쓸 값 그대로). */
  private def runBatch(
      rules: RuleRefresher,
      broadcaster: RuleBroadcaster,
      events: Seq[String]
  ): (Vector[(String, String)], BatchOutcome) = {
    implicit val encoder = Encoders.STRING
    val batch: DataFrame = spark.createDataset(events).toDF("json")
    val captured         = mutable.ArrayBuffer.empty[(String, String)]
    val write: DetectJob.AlertWrite = (alerts: DataFrame, _: Long) =>
      alerts.collect().foreach { (row: Row) =>
        captured += ((row.getString(0), row.getString(1)))
      }
    val noDlq: DetectJob.DlqWrite = (dlq: DataFrame, _: Long) =>
      withClue("이 시험의 이벤트는 평가 오류가 없어야 한다") { dlq.count() shouldBe 0L }
    val outcome = DetectJob.processBatch(
      rules,
      broadcaster,
      batch,
      0L,
      write = write,
      writeDlq = noDlq
    )
    (captured.toVector, outcome)
  }

  /** main처럼 시작 전에 규칙을 한 번 읽어 두고 재읽기 담당을 만든다. */
  private def refresherOf(loader: RuleLoader): RuleRefresher = {
    loader.awaitRules(timeoutMillis = 1000L, intervalMillis = 10L)
    new RuleRefresher(loader)
  }

  // ---------------------------------------------------------------------------
  // 1. 읽는 칸 여덟 매핑
  // ---------------------------------------------------------------------------

  "규칙 로딩" should "읽는 칸 여덟을 그대로 옮긴다(updated_at 포함)" in {
    val updatedAt = Instant.parse("2026-12-14T08:11:22.345Z")
    val dbRow: Map[String, Any] = Map(
      "id"           -> "R-002",
      "engine"       -> "simple",
      "source_types" -> Seq("cloudtrail"),
      "condition"    -> """{"all": [{"field": "user_type", "op": "equal", "value": "Root"}]}""",
      "on_missing"   -> null, // 비워 두면 skip
      "priority"     -> "P1",
      "group_by"     -> "cloud_account",
      "updated_at"   -> Timestamp.from(updatedAt)
    )
    val fake = new FakeJdbc(Vector(dbRow))
    FakeJdbc.next.set(() => fake.connection)

    val rows = new JdbcRuleRowSource(DbSettings("jdbc:fake:detect-rules", "detect_job", "secret")).readRows()

    rows.size shouldBe 1
    val row = rows.head
    row.id shouldBe "R-002"
    row.engine shouldBe "simple"
    row.sourceTypes shouldBe Vector("cloudtrail")     // text[] 매핑
    row.conditionText should include("\"user_type\"") // condition::text
    row.onMissing shouldBe None                       // 비어 있으면 None → skip
    row.priority shouldBe "P1"
    row.groupBy shouldBe "cloud_account"
    row.updatedAt shouldBe Some(updatedAt)            // timestamptz → Instant

    // 읽은 행이 곧 규칙이 된다(검증을 통과한다)
    val rule = DetectRuleParser.fromRow(row).right.get
    rule.onMissing shouldBe "skip"
    rule.condition.lines shouldBe Vector(
      DetectRule.ConditionLine(DetectRule.FieldRef("user_type", Vector.empty), DetectRule.Operator.Equal("Root"))
    )
  }

  it should "답이 끊겨도 끝없이 기다리지 않게 소켓 제한을 질의 제한보다 길게 건다" in {
    Seq(5, 300).foreach { seconds =>
      val fake = new FakeJdbc(Vector.empty)
      FakeJdbc.next.set(() => fake.connection)
      new JdbcRuleRowSource(DbSettings("jdbc:fake:detect-rules", "detect_job", "secret", seconds)).readRows()

      val props = FakeJdbc.lastInfo.get()
      props.getProperty("connectTimeout") shouldBe seconds.toString
      props.getProperty("loginTimeout") shouldBe seconds.toString
      fake.queryTimeout shouldBe Some(seconds)
      props.getProperty("socketTimeout") shouldBe (seconds * 2).toString   // 0(무한)이 아니고, 질의 제한보다 길다
    }
  }

  // ---------------------------------------------------------------------------
  // 2. 읽기 전용
  // ---------------------------------------------------------------------------

  "탐지 작업" should "규칙을 PostgreSQL에서 읽기만 한다(SELECT 한 문장 · 읽기 전용 커넥션)" in {
    RuleRowSource.SelectSql.trim should startWith("SELECT")
    RuleRowSource.SelectSql should include("FROM detect_rules")
    RuleRowSource.SelectSql should include("ORDER BY id")
    Seq("id", "engine", "source_types", "condition::text", "on_missing", "priority", "group_by", "updated_at")
      .foreach(column => RuleRowSource.SelectSql should include(column))
    // 표시용 칸은 읽지 않는다(관제 화면이 rule_id로 조인한다)
    Seq("name", "description").foreach(column => RuleRowSource.SelectSql should not include column)

    val lower = RuleRowSource.SelectSql.toLowerCase
    Seq("insert", "update", "delete", "truncate", "create", "drop", "alter", "grant", "copy")
      .foreach(keyword => withClue(s"쓰기 문장이 섞였다: $keyword") {
        lower should not include s" $keyword "
      })
    lower.split(";").count(_.trim.nonEmpty) shouldBe 1 // 문장 하나

    // 실제 호출 경로도 읽기 전용 커넥션 · 읽기 전용 결과셋으로만 돈다
    val fake = new FakeJdbc(Vector(Map(
      "id" -> "R-002", "engine" -> "simple",
      "source_types" -> Seq("cloudtrail"),
      "condition" -> """{"all": [{"field": "user_type", "op": "equal", "value": "Root"}]}""",
      "on_missing" -> "skip", "priority" -> "P1", "group_by" -> "cloud_account",
      "updated_at" -> Timestamp.from(Instant.parse("2026-12-14T08:00:00Z"))
    )))
    FakeJdbc.next.set(() => fake.connection)

    new JdbcRuleRowSource(DbSettings("jdbc:fake:detect-rules", "detect_job", "secret")).readRows()

    fake.readOnly shouldBe Some(true)          // setReadOnly(true)
    fake.rolledBack shouldBe true              // 열린 트랜잭션은 되돌려 정리한다
    fake.closed shouldBe true
    fake.executedSql should not be empty
    fake.executedSql.foreach { sql =>
      sql.trim.toUpperCase should startWith("SELECT")
      sql should not include "detect_rules WHERE" // 전체를 읽는다(규칙셋 서명을 만들려면 전부 필요)
    }
  }

  // ---------------------------------------------------------------------------
  // 3. 형식 틀린 규칙 행은 그 규칙만 뺀다
  // ---------------------------------------------------------------------------

  it should "id 형식이 아닌 행은 그 규칙만 뺀다" in {
    val ruleSet = RuleSetBuilder.fromRows(
      Vector(
        ruleRow(id = "R-002"),
        ruleRow(id = "X-99"),          // 형식 틀린 번호
        ruleRow(id = "R-1234"),        // 네 자리 번호
        ruleRow(id = "R-12"),          // 두 자리 번호
        ruleRow(id = "r-003")          // 소문자
      )
    )

    ruleSet.rules.map(_.id) shouldBe Vector("R-002")
    ruleSet.rejected.map(_.id).toSet shouldBe Set("X-99", "R-1234", "R-12", "r-003")
    ruleSet.rejected.foreach { rejected =>
      rejected.reasons.exists(_.contains("형식이 아니다")) shouldBe true
    }
  }

  it should "condition 내부 모양이 틀린 행은 그 규칙만 뺀다" in {
    val broken = Vector(
      ruleRow(id = "R-101", condition = """{"all": []}"""),
      ruleRow(id = "R-102", condition = """[{"field": "user_type"}]"""),
      ruleRow(id = "R-103", condition = """{"all": [{"field": "user_type", "op": "equal", "value": "Root"}"""),
      ruleRow(id = "R-104", condition = """{"all": [{"field": "user_type", "op": "like", "value": "Root"}]}"""),
      ruleRow(id = "R-105", condition = """{"all": [{"field": "user_type", "op": "equal"}]}"""),
      ruleRow(id = "R-106", condition = """{"all": [{"field": "requestParameters.policyArn", "op": "equal", "value": "x"}]}"""),
      ruleRow(id = "R-107", condition = """{"all": [{"field": "a", "op": "equal", "value": "1"}, {"field": "b", "op": "in", "value": "2"}]}"""),
      ruleRow(id = "R-108", condition = """{"match": [{"field": "a", "op": "equal", "value": "1"}]}""")
    )
    val ruleSet = RuleSetBuilder.fromRows(ruleRow(id = "R-002") +: broken)

    ruleSet.rules.map(_.id) shouldBe Vector("R-002")
    ruleSet.rejected.map(_.id).toSet shouldBe broken.map(_.id).toSet

    // 왜 빠졌는지 남는다(운영자가 테이블을 고칠 수 있게)
    val reasons = ruleSet.rejected.flatMap(_.reasons).mkString(" ")
    reasons should include("지원하지 않는다")       // 모르는 연산자
    reasons should include("중첩 경로")             // 정규화 필드는 한 단계
    reasons should include("2번째 줄")              // 여러 줄 가운데 틀린 줄을 가리킨다
    reasons should include("JSON으로 읽히지 않는다")
  }

  it should "허용 값이 아닌 engine · priority · on_missing · source_types 도 그 규칙만 뺀다" in {
    val ruleSet = RuleSetBuilder.fromRows(
      Vector(
        ruleRow(id = "R-002"),
        ruleRow(id = "R-201", engine = "window"),
        ruleRow(id = "R-202", priority = "P9"),
        ruleRow(id = "R-203", onMissing = Some("error")),
        ruleRow(id = "R-204", sourceTypes = Vector("modsec")),
        ruleRow(id = "R-205", sourceTypes = Vector.empty)
      )
    )
    ruleSet.rules.map(_.id) shouldBe Vector("R-002")
    ruleSet.rejected.map(_.id).toSet shouldBe Set("R-201", "R-202", "R-203", "R-204", "R-205")
  }

  it should "규칙 한 행을 읽다 예상 못 한 예외가 나도 그 규칙만 뺀다 — DB 불통으로 보지 않는다" in {
    // 너무 큰 소수 — JSON으로는 읽히지만 십진수로 바꾸다 예외가 난다
    val hugeValue = "1" + "0" * 400 + ".5"
    val broken = ruleRow(id = "R-206", condition = s"""{"all": [{"field": "http_status", "op": "equal", "value": $hugeValue}]}""")
    val ruleSet = RuleSetBuilder.fromRows(Vector(ruleRow(id = "R-002"), broken))

    ruleSet.rules.map(_.id) shouldBe Vector("R-002")
    ruleSet.rejected.map(_.id) shouldBe Vector("R-206")
  }

  // ---------------------------------------------------------------------------
  // 4. 규칙셋 서명 — 추가 · 수정 · 삭제
  // ---------------------------------------------------------------------------

  "규칙셋 서명" should "규칙의 추가 · 수정 · 삭제를 모두 잡는다" in {
    val base    = Vector(ruleRow(id = "R-002"), ruleRow(id = "R-003"))
    val same    = Vector(ruleRow(id = "R-002"), ruleRow(id = "R-003"))
    val added   = base :+ ruleRow(id = "R-004")
    val modified = Vector(ruleRow(id = "R-002"), ruleRow(id = "R-003", priority = "P2"))
    val removed  = Vector(ruleRow(id = "R-002"))

    RuleHashing.signatureOf(same) shouldBe RuleHashing.signatureOf(base) // 같으면 같은 값(배포하지 않는다)
    RuleHashing.signatureOf(added) should not be RuleHashing.signatureOf(base)
    RuleHashing.signatureOf(modified) should not be RuleHashing.signatureOf(base)
    RuleHashing.signatureOf(removed) should not be RuleHashing.signatureOf(base)
    RuleHashing.signatureOf(base) should fullyMatch regex "[0-9a-f]{64}" // SHA-256 16진수 64자

    // 조건만 고쳐도 잡는다
    RuleHashing.signatureOf(Vector(ruleRow(id = "R-002", condition = """{"all": [{"field": "user_type", "op": "equal", "value": "IAMUser"}]}"""))) should
      not be RuleHashing.signatureOf(Vector(ruleRow(id = "R-002")))
  }

  it should "updated_at 만 바뀌면 서명이 그대로다(이름 · 설명만 고쳐 트리거가 찍은 경우)" in {
    val base    = RuleHashing.signatureOf(Vector(ruleRow()))
    val touched = RuleHashing.signatureOf(Vector(ruleRow(updatedAt = Some(Instant.parse("2026-12-18T06:00:00Z")))))
    touched shouldBe base
    RuleHashing.signatureOf(Vector(ruleRow(updatedAt = None))) shouldBe base
  }

  it should "대조에 쓰는 일곱 칸은 하나만 바뀌어도 서명이 바뀐다" in {
    val base = RuleHashing.signatureOf(Vector(ruleRow()))
    Vector(
      "id"           -> ruleRow(id = "R-009"),
      "engine"       -> ruleRow(engine = "threshold"),
      "source_types" -> ruleRow(sourceTypes = Vector("cloudtrail", "aws_waf")),
      "condition"    -> ruleRow(condition = """{"all": [{"field": "user_type", "op": "equal", "value": "IAMUser"}]}"""),
      "on_missing"   -> ruleRow(onMissing = None),
      "priority"     -> ruleRow(priority = "P2"),
      "group_by"     -> ruleRow(groupBy = "user")
    ).foreach { case (column, changed) =>
      withClue(s"$column 을 고쳤는데 서명이 그대로다 — ") {
        RuleHashing.signatureOf(Vector(changed)) should not be base
      }
    }
  }

  "규칙셋" should "가장 최근에 고친 규칙과 그 updated_at 을 알려 준다(로그에서 반영 확인용)" in {
    val ruleSet = RuleSetBuilder.fromRows(Vector(
      ruleRow(id = "R-002", updatedAt = Some(Instant.parse("2026-12-14T08:00:00Z"))),
      ruleRow(id = "R-003", updatedAt = Some(Instant.parse("2026-12-18T06:00:00Z"))),
      ruleRow(id = "R-004", updatedAt = None)
    ))
    ruleSet.lastUpdated shouldBe Some("R-003" -> Instant.parse("2026-12-18T06:00:00Z"))
    DetectJob.lastUpdatedText(ruleSet) shouldBe " · 최근 수정 R-003 (2026-12-18T06:00:00Z)"

    val noStamp = RuleSetBuilder.fromRows(Vector(ruleRow(updatedAt = None)))
    noStamp.lastUpdated shouldBe None
    DetectJob.lastUpdatedText(noStamp) shouldBe ""
  }

  // ---------------------------------------------------------------------------
  // 5. DB 불통 · 콜드 스타트
  // ---------------------------------------------------------------------------

  "규칙 로더" should "DB에 닿지 못하면 직전 규칙셋으로 계속하고 경보를 한 번 낸다" in {
    val (loader, source, alarms) = newLoader(ruleRow(id = "R-002"))

    loader.refresh() match {
      case RefreshResult.Loaded(ruleSet, changed) =>
        ruleSet.size shouldBe 1
        ruleSet.source shouldBe RuleSet.Source.Database
        changed shouldBe true
      case other => fail(s"첫 읽기는 Loaded 여야 한다: $other")
    }

    source.failure = Some(new SQLException("connection refused: localhost:5432"))

    loader.refresh() match {
      case RefreshResult.KeptLastKnownGood(ruleSet, error) =>
        ruleSet.size shouldBe 1                            // 직전 규칙 그대로
        ruleSet.ruleIds shouldBe Vector("R-002")
        ruleSet.source shouldBe RuleSet.Source.LastKnownGood
        error shouldBe a[SQLException]
      case other => fail(s"불통이면 KeptLastKnownGood 이어야 한다: $other")
    }
    // 배치마다 다시 실패해도 경보는 불통 구간마다 한 번이다
    loader.refresh() shouldBe a[RefreshResult.KeptLastKnownGood]
    alarms.count("detect_rules_db_unreachable") shouldBe 1

    // 다시 닿으면 그대로 진행한다(경보를 또 내지 않는다)
    source.failure = None
    loader.refresh() shouldBe a[RefreshResult.Loaded]
    alarms.count("detect_rules_db_unreachable") shouldBe 1
  }

  it should "서명이 같으면 행을 다시 파싱하지 않고 직전 규칙셋을 쓴다(읽은 시각만 새로)" in {
    val (loader, source, _) = newLoader(ruleRow(id = "R-002"))

    val first = loader.refresh() match {
      case RefreshResult.Loaded(ruleSet, changed) => changed shouldBe true; ruleSet
      case other                                  => fail(s"첫 읽기는 Loaded 여야 한다: $other")
    }
    loader.refresh() match {
      case RefreshResult.Loaded(ruleSet, changed) =>
        changed shouldBe false
        (ruleSet.rules eq first.rules) shouldBe true            // 같은 객체 — 다시 파싱하지 않았다
        ruleSet.signature shouldBe first.signature
        ruleSet.source shouldBe RuleSet.Source.Database
        ruleSet.loadedAt.isBefore(first.loadedAt) shouldBe false
      case other => fail(s"두 번째 읽기도 Loaded 여야 한다: $other")
    }
    source.reads shouldBe 2                                     // DB는 매 배치 그대로 읽는다

    // 행이 바뀌면 다시 파싱한다
    source.rows = Vector(ruleRow(id = "R-002"), ruleRow(id = "R-003"))
    loader.refresh() match {
      case RefreshResult.Loaded(ruleSet, changed) =>
        changed shouldBe true
        ruleSet.ruleIds shouldBe Vector("R-002", "R-003")
      case other => fail(s"바뀐 뒤 읽기도 Loaded 여야 한다: $other")
    }
  }

  it should "불통에서 돌아왔을 때 서명이 같아도 출처는 Database 다" in {
    val (loader, source, _) = newLoader(ruleRow(id = "R-002"))
    loader.refresh()
    source.failure = Some(new SQLException("connection refused: localhost:5432"))
    loader.refresh() shouldBe a[RefreshResult.KeptLastKnownGood]
    source.failure = None
    loader.refresh() match {
      case RefreshResult.Loaded(ruleSet, changed) =>
        changed shouldBe false
        ruleSet.source shouldBe RuleSet.Source.Database
      case other => fail(s"다시 닿으면 Loaded 여야 한다: $other")
    }
  }

  it should "콜드 스타트면 경보를 내고, 규칙 없이 이벤트를 대조하지 않는다" in {
    val (loader, source, alarms) = newLoader(ruleRow(id = "R-002"))
    source.failure = Some(new SQLException("규칙 DB가 아직 떠 있지 않다"))

    loader.refresh() shouldBe a[RefreshResult.ColdStart]
    loader.current shouldBe None
    alarms.count("detect_rules_db_unreachable") shouldBe 1

    // 닿을 때까지 재시도 — 한도 안에 닿으면 규칙을 얻는다
    new Thread(() => {
      Thread.sleep(150L)
      source.failure = None
    }).start()
    val ruleSet = loader.awaitRules(timeoutMillis = 5000L, intervalMillis = 50L)
    ruleSet.ruleIds shouldBe Vector("R-002")

    // 한도 안에 닿지 못하면 예외 — 이벤트를 조용히 버리지 않는다
    val (cold, coldSource, _) = newLoader(ruleRow(id = "R-002"))
    coldSource.failure = Some(new SQLException("계속 불통"))
    an[IllegalStateException] should be thrownBy cold.awaitRules(timeoutMillis = 300L, intervalMillis = 50L)
  }

  // ---------------------------------------------------------------------------
  // 6. 모든 규칙에 대어 보기(멀티 라벨) · source_types · on_missing
  // ---------------------------------------------------------------------------

  "최소 대조" should "이벤트마다 모든 규칙에 대어 본다 — 처음 맞은 규칙에서 멈추지 않는다" in {
    // 세 규칙이 한 이벤트에 모두 걸린다(R-002 · R-900 은 같은 조건, R-901 은 다른 필드)
    val ruleSet = RuleSetBuilder.fromRows(
      Vector(
        ruleRow(id = "R-002", priority = "P1", groupBy = "cloud_account"),
        ruleRow(id = "R-900", priority = "P3", groupBy = "src_ip"),
        ruleRow(
          id = "R-901",
          priority = "P2",
          groupBy = "user",
          condition = """{"all": [{"field": "event_name", "op": "equal", "value": "ConsoleLogin"}]}"""
        ),
        ruleRow(
          id = "R-902",
          priority = "P2",
          condition = """{"all": [{"field": "event_name", "op": "equal", "value": "DeleteTrail"}]}"""
        )
      )
    )

    val json = eventJson(
      "evt-1",
      "user_type"     -> "Root",
      "cloud_account" -> "123456789012",
      "src_ip"        -> "203.0.113.9",
      "user"          -> "root",
      "event_name"    -> "ConsoleLogin"
    )

    val evaluation = MinimalMatcher.evaluate(ruleSet, json).right.get

    evaluation.matched.map(_.ruleId) shouldBe Vector("R-002", "R-900", "R-901") // 셋 다 걸린다
    evaluation.notMatched shouldBe Vector("R-902")
    evaluation.matched.map(_.priority) shouldBe Vector("P1", "P3", "P2")
    // 그룹 키는 규칙마다 제 필드에서 꺼낸다
    evaluation.matched.map(m => m.groupName -> m.groupValue) shouldBe Vector(
      "cloud_account" -> "123456789012",
      "src_ip"        -> "203.0.113.9",
      "user"          -> "root"
    )

    // 탐지 결과는 이벤트당 한 건이고, 걸린 규칙이 모두 배열에 담긴다
    val alert = parsedAlert(MinimalMatcher.alertJson(evaluation).get)
    alert.get("matched_rules").size() shouldBe 3
    alert.get("engine").asText() shouldBe "simple" // 대표 규칙의 engine — 걸릴 때 함께 담아 둔 값
    alert.get("detection_id").asText() shouldBe DetectionId.forEvent("evt-1", Vector("R-002", "R-900", "R-901"))
    alert.get("event_id") shouldBe null // 근거 이벤트의 식별자는 알림에 싣지 않는다
  }

  it should "source_types 가 다른 규칙은 대조 대상에서 뺀다" in {
    val ruleSet = RuleSetBuilder.fromRows(
      Vector(
        ruleRow(id = "R-002", sourceTypes = Vector("cloudtrail")),
        ruleRow(id = "R-010", sourceTypes = Vector("aws_waf"))
      )
    )
    val evaluation = MinimalMatcher.evaluate(ruleSet, eventJson("evt-2", "user_type" -> "Root")).right.get

    evaluation.matched.map(_.ruleId) shouldBe Vector("R-002")
    evaluation.filteredOut shouldBe Vector("R-010")
    evaluation.notMatched shouldBe empty
  }

  it should "조건 필드가 없으면 on_missing(skip)대로 걸리지 않은 것으로 본다" in {
    val ruleSet = RuleSetBuilder.fromRows(Vector(ruleRow(id = "R-002")))
    val evaluation = MinimalMatcher.evaluate(ruleSet, eventJson("evt-3")).right.get // user_type 없음

    evaluation.matched shouldBe empty
    evaluation.skipped shouldBe Vector("R-002")
    evaluation.failed shouldBe empty
    MinimalMatcher.alertJson(evaluation) shouldBe None
  }

  it should "equal 은 값 전체를 견주고, 스칼라가 아닌 값은 평가 오류로 넘긴다" in {
    val ruleSet = RuleSetBuilder.fromRows(Vector(ruleRow(id = "R-002")))

    val exact = MinimalMatcher.evaluate(ruleSet, eventJson("evt-4", "user_type" -> "Root")).right.get
    exact.matched.map(_.ruleId) shouldBe Vector("R-002")

    val partial = MinimalMatcher.evaluate(ruleSet, eventJson("evt-5", "user_type" -> "RootUser")).right.get
    partial.matched shouldBe empty // 부분 문자열로 걸리지 않는다

    val listValue = MinimalMatcher.evaluate(ruleSet, jsonWithArray("evt-6", "user_type", Vector("Root"))).right.get
    listValue.failed.map(_.ruleId) shouldBe Vector("R-002") // 타입이 맞지 않는다 → T-004가 RULE_ERROR
  }

  private def jsonWithArray(eventId: String, field: String, values: Vector[String]): String = {
    val node = mapper.createObjectNode()
    node.put("event_id", eventId)
    node.put("@timestamp", "2026-12-14T08:05:00Z")
    node.put("source_type", "cloudtrail")
    node.put("event_count", 1)
    node.put("ingested_at", "2026-12-14T08:05:02Z")
    node.put("host", "acct-123456789012")
    node.put("message", "이벤트 한 줄")
    node.put("raw", "{}")
    val array = node.putArray(field)
    values.foreach(array.add)
    mapper.writeValueAsString(node)
  }

  // ---------------------------------------------------------------------------
  // 7. [수용 기준] 규칙 행을 더해도 코드를 고치지 않는다 — 로컬 Spark
  // ---------------------------------------------------------------------------

  "G06a-T-001 [수용 기준]" should "test_detect_new_rule_row_needs_no_code_change — 규칙 표에 행 하나를 더하고 신호를 보내면 다음 배치에 새 알림이 나온다" in {
    val (loader, source, _) = newLoader(ruleRow(id = "R-002"))
    val rules               = refresherOf(loader)
    val broadcaster         = new RuleBroadcaster(spark)
    try {

    val rootLogin = eventJson(
      "evt-100",
      "user_type"     -> "Root",
      "cloud_account" -> "123456789012",
      "user"          -> "root",
      "event_name"    -> "ConsoleLogin"
    )
    val iamDelete = eventJson(
      "evt-101",
      "user_type"  -> "IAMUser",
      "user"       -> "dev-kim",
      "event_name" -> "DeleteTrail",
      "src_ip"     -> "203.0.113.9"
    )
    val events = Seq(rootLogin, iamDelete)

    // (1) 지금 규칙으로 한 배치 — R-002 하나만 울린다
    val (firstAlerts, firstOutcome) = runBatch(rules, broadcaster, events)
    firstOutcome.rulesChanged shouldBe true
    firstOutcome.redeployed shouldBe true
    firstAlerts.size shouldBe 1
    parsedAlert(firstAlerts.head._2).get("rule_id").asText() shouldBe "R-002"
    parsedAlert(firstAlerts.head._2).get("priority").asText() shouldBe "P1"
    parsedAlert(firstAlerts.head._2).get("group").get("cloud_account").asText() shouldBe "123456789012"   // {그룹 키 필드: 값}
    firstAlerts.head._1 shouldBe "R-002|123456789012" // 메시지 키 = 대표 규칙 번호 + 그룹 키 값

    // (2) 규칙 창에서 새 규칙을 등록한다 — 코드는 한 줄도 고치지 않는다
    source.rows = source.rows :+ ruleRow(
      id = "R-905",                // CloudTrail 흔적 삭제
      condition = """{"all": [{"field": "event_name", "op": "equal", "value": "DeleteTrail"}]}""",
      priority = "P2",
      groupBy = "src_ip"
    )

    // (3) 백엔드가 보낸 rules_changed 신호를 받아 다시 읽는다
    RuleCommands.isRulesChanged("""{"type": "rules_changed", "at": "2026-12-19T07:00:00Z", "rule_ids": ["R-905"]}""") shouldBe true
    rules.request()
    rules.tick() shouldBe true

    // (4) 다음 배치 — 새 규칙의 알림이 하나 더 나오고, 위험 등급은 그 행의 값이다
    val (secondAlerts, secondOutcome) = runBatch(rules, broadcaster, events)
    secondOutcome.rulesChanged shouldBe true
    secondOutcome.redeployed shouldBe true // 서명이 바뀌어 다시 배포했다
    secondAlerts.size shouldBe 2

    val byRule = secondAlerts.map { case (key, json) => parsedAlert(json).get("rule_id").asText() -> parsedAlert(json) }.toMap
    byRule.keySet shouldBe Set("R-002", "R-905")
    byRule("R-905").get("priority").asText() shouldBe "P2"                                  // 그 행의 위험 등급
    byRule("R-905").get("group").get("src_ip").asText() shouldBe "203.0.113.9"              // 그 행의 그룹 키 필드
    byRule("R-905").get("group").size() shouldBe 1
    byRule("R-905").get("engine").asText() shouldBe "simple"
    byRule("R-905").get("source_type").asText() shouldBe "cloudtrail"
    byRule("R-905").get("occurred_at").asText() shouldBe "2026-12-14T08:05:00Z"
    byRule("R-905").get("matched_rules").size() shouldBe 1

    // (5) DB는 시작할 때 한 번 · 신호에 한 번, 모두 두 번만 읽었다. 배치는 DB를 읽지 않는다
    source.reads shouldBe 2
    broadcaster.deployments shouldBe 2
    } finally broadcaster.release()
  }

  // ---------------------------------------------------------------------------
  // 8. 신호를 받았을 때만 다시 읽기 · 바뀔 때만 재배포 (RuleRefresher)
  // ---------------------------------------------------------------------------

  "규칙 다시 읽기" should "배치는 DB를 읽지 않고, 신호가 없으면 테이블을 고쳐도 다시 읽지 않는다" in {
    val (loader, source, _) = newLoader(ruleRow(id = "R-002"))
    val rules               = refresherOf(loader)
    val broadcaster         = new RuleBroadcaster(spark)
    try {
      val events = Seq(eventJson("evt-200", "user_type" -> "Root", "cloud_account" -> "123456789012"))

      runBatch(rules, broadcaster, events)
      runBatch(rules, broadcaster, events)
      source.reads shouldBe 1                                   // 시작할 때 한 번뿐 — 배치는 DB를 읽지 않는다
      broadcaster.deployments shouldBe 1

      // 테이블을 고쳐도 신호가 없으면 몇 번을 살펴도 옛 규칙으로 탐지한다
      source.rows = Vector(ruleRow(id = "R-002", priority = "P3"))
      (1 to 5).foreach(_ => rules.tick() shouldBe false)
      val (noSignal, _) = runBatch(rules, broadcaster, events)
      parsedAlert(noSignal.head._2).get("priority").asText() shouldBe "P1"
      source.reads shouldBe 1

      // 기존 규칙 변경 — 신호를 받으면 다시 읽어 다음 배치부터 반영한다
      rules.request()
      rules.tick() shouldBe true
      source.reads shouldBe 2
      val (changed, changedOutcome) = runBatch(rules, broadcaster, events)
      changedOutcome.redeployed shouldBe true
      parsedAlert(changed.head._2).get("priority").asText() shouldBe "P3"

      // 신호가 왔어도 바뀐 것이 없으면 다시 배포하지 않는다
      rules.request()
      rules.tick() shouldBe true
      val (_, sameOutcome) = runBatch(rules, broadcaster, events)
      sameOutcome.rulesChanged shouldBe false
      sameOutcome.redeployed shouldBe false
      broadcaster.deployments shouldBe 2
    } finally broadcaster.release()
  }

  it should "신호가 여러 번 몰려도 다음 tick 에 한 번만 읽는다" in {
    val (loader, source, _) = newLoader(ruleRow(id = "R-002"))
    val rules               = refresherOf(loader)
    rules.request(); rules.request(); rules.request()
    rules.tick() shouldBe true
    rules.tick() shouldBe false
    source.reads shouldBe 2                                     // 시작 1 + 신호 1
  }

  it should "신호를 받았는데 DB에 닿지 못하면 직전 규칙으로 계속하고, 닿을 때까지 다시 시도해 반영한다" in {
    val (loader, source, alarms) = newLoader(ruleRow(id = "R-002"))
    val rules                    = refresherOf(loader)
    val broadcaster              = new RuleBroadcaster(spark)
    try {
      val events = Seq(eventJson("evt-300", "user_type" -> "Root", "cloud_account" -> "123456789012"))

      // 규칙을 고치고 신호를 보냈는데 그 순간 DB가 불통이다
      source.rows    = Vector(ruleRow(id = "R-002", priority = "P3"))
      source.failure = Some(new SQLException("connection refused: localhost:5432"))
      rules.request()
      rules.tick() shouldBe true
      rules.tick() shouldBe true                                // 받은 신호를 놓지 않고 다음 tick에 또 시도한다
      rules.keptLastKnownGood shouldBe true
      alarms.count("detect_rules_db_unreachable") shouldBe 1    // 불통 구간에 경보는 한 번
      val (kept, keptOutcome) = runBatch(rules, broadcaster, events)
      keptOutcome.keptLastKnownGood shouldBe true
      parsedAlert(kept.head._2).get("priority").asText() shouldBe "P1"   // 직전 규칙으로 계속 탐지한다

      // DB가 돌아오면 새 신호 없이도 그때 받은 변경이 반영되고, 그 뒤로는 멈춘다
      source.failure = None
      rules.tick() shouldBe true
      rules.keptLastKnownGood shouldBe false
      rules.tick() shouldBe false
      val (recovered, recoveredOutcome) = runBatch(rules, broadcaster, events)
      recoveredOutcome.keptLastKnownGood shouldBe false
      parsedAlert(recovered.head._2).get("priority").asText() shouldBe "P3"
    } finally broadcaster.release()
  }

  it should "규칙이 아직 없으면 첫 tick 에 읽고, 콜드 스타트면 닿을 때까지 tick 마다 다시 시도한다" in {
    val (loader, source, _) = newLoader(ruleRow(id = "R-002"))
    source.failure = Some(new SQLException("규칙 DB가 아직 떠 있지 않다"))
    val rules = new RuleRefresher(loader)                       // awaitRules 없이 바로 만든다

    rules.tick() shouldBe true
    rules.current shouldBe None
    source.failure = None
    rules.tick() shouldBe true                                  // 시작할 때 읽지 못한 규칙은 신호 없이도 다시 시도한다
    rules.current.map(_.ruleIds) shouldBe Some(Vector("R-002"))
    rules.tick() shouldBe false
  }

  it should "규칙을 한 번도 읽지 못했으면 배치를 멈춘다(이벤트를 조용히 버리지 않는다)" in {
    val (loader, source, _) = newLoader(ruleRow(id = "R-002"))
    source.failure = Some(new SQLException("불통"))
    val rules       = new RuleRefresher(loader)
    val broadcaster = new RuleBroadcaster(spark)
    try {
      an[IllegalStateException] should be thrownBy
        runBatch(rules, broadcaster, Seq(eventJson("evt-400", "user_type" -> "Root")))
    } finally broadcaster.release()
  }

  it should "백그라운드로 띄우면 신호를 받아 스스로 다시 읽는다" in {
    val (loader, source, _) = newLoader(ruleRow(id = "R-002"))
    val rules = refresherOf(loader)
    rules.start(pollMillis = 20L)
    try {
      Thread.sleep(100L)
      source.reads shouldBe 1                                   // 신호가 없으면 띄워 두어도 읽지 않는다
      rules.request()
      val deadline = System.currentTimeMillis() + 3000L
      while (source.reads < 2 && System.currentTimeMillis() < deadline) Thread.sleep(10L)
      source.reads shouldBe 2
    } finally rules.stop()
  }

  "규칙 변경 토픽" should "type 이 rules_changed 인 JSON 객체만 약속한 모양으로 본다" in {
    RuleCommands.isRulesChanged("""{"type": "rules_changed"}""") shouldBe true
    RuleCommands.isRulesChanged("""{"type": "rules_changed", "at": "2026-12-19T07:00:00Z", "rule_ids": ["R-001"]}""") shouldBe true

    RuleCommands.isRulesChanged("""{"type": "replay_start"}""") shouldBe false   // 약속한 모양이 아니다(다시 읽되 경고한다)
    RuleCommands.isRulesChanged("""{"type": 1}""") shouldBe false
    RuleCommands.isRulesChanged("""{"at": "2026-12-19T07:00:00Z"}""") shouldBe false
    RuleCommands.isRulesChanged("""["rules_changed"]""") shouldBe false
    RuleCommands.isRulesChanged("rules_changed") shouldBe false                  // JSON 이 아니다
    RuleCommands.isRulesChanged("") shouldBe false
    RuleCommands.isRulesChanged(null) shouldBe false
  }

  it should "메시지가 한 건이라도 오면 모양과 상관없이 다시 읽고, 약속한 모양이 아닌 것은 경고용으로 골라 둔다" in {
    val received = RuleCommands.inspect(Seq(
      """{"type": "rules_changed", "at": "2026-12-19T07:00:00Z", "rule_ids": ["R-001"]}""",
      """{"type": "RULES_CHANGED"}""",        // 보내는 쪽의 실수 — 놓치지 않는다
      "아무 글자",
      null
    ))
    received.count shouldBe 4
    received.shouldReload shouldBe true
    received.unexpected shouldBe Vector("""{"type": "RULES_CHANGED"}""", "아무 글자", null)

    RuleCommands.inspect(Seq("아무 글자")).shouldReload shouldBe true                        // 모양이 틀린 것뿐이어도 다시 읽는다
    RuleCommands.inspect(Seq("""{"type": "rules_changed"}""")).unexpected shouldBe empty   // 약속대로면 경고 없음
    RuleCommands.inspect(Seq.empty).shouldReload shouldBe false                             // 오지 않으면 읽지 않는다
  }

  it should "글자 수 상한을 넘는 메시지는 약속한 모양으로 보지 않는다" in {
    val padded = """{"type": "rules_changed"}""" + (" " * RuleCommands.MaxMessageChars)   // 앞부분만 보면 맞는 JSON 이다
    RuleCommands.isRulesChanged(padded) shouldBe false
  }

  it should "경보에 싣는 값은 길면 자르고, 줄바꿈 같은 제어 문자는 글자로 바꾼다(로그 위조 막기)" in {
    RuleCommands.preview("a" * 300) shouldBe ("a" * 200 + "…")
    RuleCommands.preview("짧은 값") shouldBe "짧은 값"
    RuleCommands.preview(null) shouldBe "null"
    RuleCommands.preview("x\n[ALARM] detect_rules_db_unreachable — 가짜") shouldBe "x\\n[ALARM] detect_rules_db_unreachable — 가짜"
    RuleCommands.preview("a\r\tb" + 0.toChar + "c" + 0x2028.toChar) shouldBe "a\\r\\tb\\u0000c\\u2028"   // 유니코드 이스케이프는 소스에서 먼저 풀리므로 번호로 만든다
    RuleCommands.preview("x\ny").contains("\n") shouldBe false   // 진짜 줄바꿈은 남지 않는다
  }

  "규칙 변경 감시" should "늘 다시 읽게 하고, 약속한 모양이 아닌 메시지가 이어지는 동안 경보는 한 번만 낸다" in {
    val alarms  = new OpsAlarmSink.TestLog
    val watcher = new RulesChangedWatcher(alarms)
    val good    = """{"type": "rules_changed"}"""

    watcher.receive(1L, Seq(good)) shouldBe true
    alarms.count(RuleCommands.UnexpectedAlarm) shouldBe 0            // 약속대로면 경보 없음

    watcher.receive(2L, Seq("아무 글자")) shouldBe true                 // 모양이 틀려도 다시 읽는다
    watcher.receive(3L, Seq("또 아무 글자", good)) shouldBe true
    alarms.count(RuleCommands.UnexpectedAlarm) shouldBe 1            // 이어지는 동안 한 번

    watcher.receive(4L, Seq(good)) shouldBe true                       // 약속대로인 배치 — 구간이 끝난다
    watcher.receive(5L, Seq("다시 아무 글자")) shouldBe true
    alarms.count(RuleCommands.UnexpectedAlarm) shouldBe 2            // 새 구간이라 다시 한 번

    watcher.receive(6L, Seq.empty) shouldBe false                      // 오지 않으면 읽지 않는다
  }

  it should "경보 문구에 건수와 첫 값을 싣되, 값의 줄바꿈은 글자로 바꾼다" in {
    val alarms = new OpsAlarmSink.TestLog
    new RulesChangedWatcher(alarms).receive(1L, Seq("x\ny", "z"))
    val (name, message) = alarms.alarms.head
    name shouldBe "detect_rules_changed_unexpected"
    message should include("2건")
    message should include("x\\ny")
    message.contains("\n") shouldBe false
  }
}

// -----------------------------------------------------------------------------
// 가짜 JDBC — 진짜 PostgreSQL 없이 `JdbcRuleRowSource`의 경로를 그대로 태운다
// -----------------------------------------------------------------------------

private object FakeJdbc {

  /** 다음 `DriverManager.getConnection("jdbc:fake:…")`이 돌려줄 커넥션. */
  val next: AtomicReference[() => Connection] =
    new AtomicReference[() => Connection](() => throw new SQLException("가짜 커넥션이 준비되지 않았다"))

  /** 마지막 `getConnection`이 받은 접속 옵션. */
  val lastInfo: AtomicReference[Properties] = new AtomicReference[Properties](new Properties())

  private val driver: Driver = new Driver {
    override def connect(url: String, info: Properties): Connection =
      if (acceptsURL(url)) { lastInfo.set(info); next.get()() } else null
    override def acceptsURL(url: String): Boolean = url != null && url.startsWith("jdbc:fake:")
    override def getPropertyInfo(url: String, info: Properties): Array[DriverPropertyInfo] = Array.empty
    override def getMajorVersion: Int = 1
    override def getMinorVersion: Int = 0
    override def jdbcCompliant(): Boolean = false
    override def getParentLogger: java.util.logging.Logger = java.util.logging.Logger.getGlobal
  }

  def install(): Unit   = DriverManager.registerDriver(driver)
  def uninstall(): Unit = DriverManager.deregisterDriver(driver)
}

/** 행 하나를 `Map(열 이름 → 값)`으로 받는 가짜 `Connection` · `Statement` · `ResultSet`. */
private final class FakeJdbc(initial: Vector[Map[String, Any]]) {

  @volatile var rows: Vector[Map[String, Any]] = initial
  @volatile var readOnly: Option[Boolean]      = None
  @volatile var autoCommit: Option[Boolean]    = None
  @volatile var rolledBack: Boolean            = false
  @volatile var closed: Boolean                = false
  @volatile var queryTimeout: Option[Int]      = None
  val executedSql: mutable.ArrayBuffer[String] = mutable.ArrayBuffer.empty

  private val loader = classOf[FakeJdbc].getClassLoader

  def connection: Connection =
    Proxy
      .newProxyInstance(loader, Array[Class[_]](classOf[Connection]), new InvocationHandler {
        override def invoke(proxy: AnyRef, method: Method, args: Array[AnyRef]): AnyRef =
          method.getName match {
            case "setReadOnly"   => readOnly = Some(args(0).asInstanceOf[Boolean]); null
            case "isReadOnly"    => Boolean.box(readOnly.contains(true))
            case "setAutoCommit" => autoCommit = Some(args(0).asInstanceOf[Boolean]); null
            case "getAutoCommit" => Boolean.box(autoCommit.getOrElse(true))
            case "prepareStatement" =>
              executedSql += args(0).asInstanceOf[String]
              statement
            case "createStatement" => statement
            case "rollback"        => rolledBack = true; null
            case "commit"          => null
            case "close"           => closed = true; null
            case "isClosed"        => Boolean.box(closed)
            case _                 => defaultValue(method)
          }
      })
      .asInstanceOf[Connection]

  private def statement: java.sql.PreparedStatement =
    Proxy
      .newProxyInstance(loader, Array[Class[_]](classOf[java.sql.PreparedStatement]), new InvocationHandler {
        override def invoke(proxy: AnyRef, method: Method, args: Array[AnyRef]): AnyRef =
          method.getName match {
            case "executeQuery" =>
              if (args != null && args.length == 1 && args(0).isInstanceOf[String])
                executedSql += args(0).asInstanceOf[String]
              resultSet
            case "setQueryTimeout" => queryTimeout = Some(args(0).asInstanceOf[Int]); null
            case "isClosed" => Boolean.box(false)
            case _          => defaultValue(method)
          }
      })
      .asInstanceOf[java.sql.PreparedStatement]

  private def resultSet: java.sql.ResultSet = {
    var cursor = -1
    Proxy
      .newProxyInstance(loader, Array[Class[_]](classOf[java.sql.ResultSet]), new InvocationHandler {
        override def invoke(proxy: AnyRef, method: Method, args: Array[AnyRef]): AnyRef =
          method.getName match {
            case "next" =>
              cursor += 1
              Boolean.box(cursor < rows.size)
            case "getString" =>
              value(cursor, args) match {
                case null => null
                case v    => v.toString
              }
            case "getTimestamp" =>
              value(cursor, args) match {
                case null                     => null
                case t: Timestamp             => t
                case i: Instant               => Timestamp.from(i)
                case s: String                => Timestamp.valueOf(s)
                case other                    => throw new SQLException(s"timestamp가 아니다: $other")
              }
            case "getArray" =>
              value(cursor, args) match {
                case null      => null
                case values: Seq[_] => sqlArray(values.map(_.toString).toArray)
                case other     => throw new SQLException(s"배열이 아니다: $other")
              }
            case "wasNull" => Boolean.box(false)
            case "isClosed" => Boolean.box(false)
            case _         => defaultValue(method)
          }
      })
      .asInstanceOf[java.sql.ResultSet]
  }

  private def sqlArray(values: Array[String]): java.sql.Array =
    Proxy
      .newProxyInstance(loader, Array[Class[_]](classOf[java.sql.Array]), new InvocationHandler {
        override def invoke(proxy: AnyRef, method: Method, args: Array[AnyRef]): AnyRef =
          method.getName match {
            case "getArray"       => values.asInstanceOf[Array[AnyRef]]
            case "getBaseTypeName" => "text"
            case "getBaseType"     => Int.box(java.sql.Types.ARRAY)
            case _                 => defaultValue(method)
          }
      })
      .asInstanceOf[java.sql.Array]

  private def value(cursor: Int, args: Array[AnyRef]): Any = {
    if (cursor < 0 || cursor >= rows.size) throw new SQLException("결과셋 커서가 범위를 벗어났다")
    args(0) match {
      case label: String => rows(cursor).getOrElse(label, null)
      case other         => throw new SQLException(s"열 번호로 읽지 않는다(이름으로 읽는다): $other")
    }
  }

  private def defaultValue(method: Method): AnyRef =
    if (!method.getReturnType.isPrimitive) null
    else
      method.getReturnType match {
        case java.lang.Integer.TYPE => Int.box(0)
        case java.lang.Long.TYPE    => Long.box(0L)
        case java.lang.Boolean.TYPE => Boolean.box(false)
        case java.lang.Double.TYPE  => Double.box(0.0d)
        case java.lang.Float.TYPE   => Float.box(0.0f)
        case java.lang.Short.TYPE   => Short.box(0)
        case java.lang.Byte.TYPE    => Byte.box(0)
        case java.lang.Character.TYPE => Char.box(' ')
        case _                      => null
      }
}
