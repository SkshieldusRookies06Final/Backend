package detect

import detect.alarm.AlarmSink
import detect.job.DetectJob
import detect.loader.{RuleLoader, RuleRefresher, RuleRowSource}
import detect.matcher.MinimalMatcher
import detect.model.{DetectRule, RawRuleRow, RuleSet}
import detect.rule.{DetectRuleParser, RuleSetBuilder}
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
 * G06a-T-002 — 조건 평가기(`equal` · `in` · `contains` · `prefix` · 권한 항목 검사 · `raw` 경로 `equal`).
 *
 * 연산자 하나하나와 여러 줄 AND는 대조기만으로 보고, 인수조건 두 행은 로컬 Spark로 배치를 한 번 돌려 본다.
 */
final class DetectConditionSpec extends AnyFlatSpec with Matchers with BeforeAndAfterAll {

  private val mapper = new ObjectMapper()
  private var spark: SparkSession = _

  override def beforeAll(): Unit = {
    super.beforeAll()
    spark = SparkSession.builder()
      .master("local[2]")
      .appName("G06a-T-002 DetectConditionSpec")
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

  /** `detect_r001_ports`(G-16 정해진 값) — R-001 행이 조건에 그대로 싣는 값이다. */
  private val R001Ports = "[22, 3389, 3306, 5432, 6379, 9092, 9200, 5140, 5141, 5142]"
  private val R001Condition =
    s"""{"all": [
       |  {"field": "event_name", "op": "equal", "value": "AuthorizeSecurityGroupIngress"},
       |  {"field": "raw.requestParameters", "op": "ip_permission", "value": {"cidrs": ["0.0.0.0/0", "::/0"], "ports": $R001Ports}}
       |]}""".stripMargin
  private val R004Condition =
    """{"all": [
      |  {"field": "event_name", "op": "in", "value": ["AttachUserPolicy", "AttachRolePolicy", "AttachGroupPolicy"]},
      |  {"field": "raw.requestParameters.policyArn", "op": "equal", "value": "arn:aws:iam::aws:policy/AdministratorAccess"}
      |]}""".stripMargin

  private def row(
      id: String,
      condition: String,
      sourceTypes: Vector[String] = Vector("cloudtrail"),
      priority: String = "P2",
      groupBy: String = "user"
  ): RawRuleRow =
    RawRuleRow(id, "simple", sourceTypes, condition, Some("skip"), priority, groupBy,
      Some(Instant.parse("2026-12-17T00:00:00Z")))

  private def line(field: String, op: String, value: String): String =
    s"""{"field": "$field", "op": "$op", "value": $value}"""

  private def cond(lines: String*): String = lines.mkString("""{"all": [""", ", ", "]}")

  private def rules(rows: RawRuleRow*): RuleSet = {
    val set = RuleSetBuilder.fromRows(rows.toVector)
    withClue(s"뺀 행: ${set.rejected}") { set.rejected shouldBe empty }
    set
  }

  /** 정규화 이벤트 하나 — 필수 필드를 채우고 `extra`로 필드를 더하거나 덮는다. */
  private def event(eventId: String, sourceType: String = "cloudtrail")(extra: ObjectNode => Unit): String = {
    val node = mapper.createObjectNode()
    node.put("event_id", eventId)
    node.put("@timestamp", "2026-12-17T00:05:00Z")
    node.put("event_count", 1)
    node.put("ingested_at", "2026-12-17T00:05:02Z")
    node.put("source_type", sourceType)
    node.put("host", "acct-111122223333")
    node.put("message", "이벤트 한 줄")
    node.put("raw", "{}")
    node.put("user", s"user-$eventId")
    extra(node)
    mapper.writeValueAsString(node)
  }

  /** 보안 그룹 호출(CloudTrail 기록 한 건)의 `raw` — `requestParameters`만 갈아 끼운다. */
  private def sgEvent(eventId: String, requestParameters: String): String =
    event(eventId) { n =>
      n.put("event_name", "AuthorizeSecurityGroupIngress")
      n.put("raw", s"""{"eventName": "AuthorizeSecurityGroupIngress", "requestParameters": $requestParameters}""")
    }

  private def item(protocol: String, from: Int, to: Int, v4: Seq[String] = Nil, v6: Seq[String] = Nil): String = {
    val ipRanges   = v4.map(c => s"""{"cidrIp": "$c"}""").mkString(",")
    val ipv6Ranges = v6.map(c => s"""{"cidrIpv6": "$c"}""").mkString(",")
    s"""{"ipProtocol": "$protocol", "fromPort": $from, "toPort": $to, "groups": {},
       | "ipRanges": {"items": [$ipRanges]}, "ipv6Ranges": {"items": [$ipv6Ranges]}, "prefixListIds": {}}""".stripMargin
  }

  private def items(entries: String*): String = s"""{"groupId": "sg-0123", "ipPermissions": {"items": [${entries.mkString(",")}]}}"""

  private def matchedIds(set: RuleSet, json: String): Vector[String] =
    MinimalMatcher.evaluate(set, json).right.get.matched.map(_.ruleId)

  private def failedIds(set: RuleSet, json: String): Vector[String] =
    MinimalMatcher.evaluate(set, json).right.get.failed.map(_.ruleId)

  // ---------------------------------------------------------------------------
  // 1. 조건 JSON 읽기 — 연산자마다 값의 모양을 검사하고, 틀리면 그 규칙만 뺀다
  // ---------------------------------------------------------------------------

  "조건 JSON" should "연산자 다섯을 읽는다(equal · in · contains · prefix · ip_permission)" in {
    val rule = DetectRuleParser.fromRow(row("R-901", cond(
      line("user_type", "equal", "\"Root\""),
      line("event_name", "in", """["A", "B"]"""),
      line("url_path", "contains", "\"/rest/\""),
      line("rule_labels", "prefix", "\"awswaf:\""),
      line("raw.requestParameters", "ip_permission", s"""{"cidrs": ["0.0.0.0/0"], "ports": [22, 22, 3389]}""")
    ))).right.get

    rule.condition.lines.map(_.operator) shouldBe Vector(
      DetectRule.Operator.Equal("Root"),
      DetectRule.Operator.In(Vector("A", "B")),
      DetectRule.Operator.Contains("/rest/"),
      DetectRule.Operator.Prefix("awswaf:"),
      DetectRule.Operator.IpPermission(Vector("0.0.0.0/0"), Vector(22, 3389)) // 포트는 겹침을 지우고 정렬
    )
    rule.condition.lines.last.field shouldBe DetectRule.FieldRef("raw.requestParameters", Vector("requestParameters"))
    rule.condition.readsRaw shouldBe true
  }

  it should "숫자 값은 22.0 → \"22\"로 맞춰 둔다(이벤트 쪽과 같은 표기)" in {
    val rule = DetectRuleParser.fromRow(row("R-902", cond(line("dst_count", "in", "[22.0, 3389]")))).right.get
    rule.condition.lines.head.operator shouldBe DetectRule.Operator.In(Vector("22", "3389"))
  }

  it should "모양이 틀린 줄이 있으면 그 규칙만 뺀다" in {
    val broken = Vector(
      "R-911" -> cond(line("user_type", "regex", "\"R.*\"")),                                     // 모르는 연산자
      "R-912" -> cond(line("event_name", "in", "\"A\"")),                                         // in 은 목록
      "R-913" -> cond(line("event_name", "in", "[]")),                                            // 빈 목록
      "R-914" -> cond(line("url_path", "contains", "3")),                                         // contains 는 문자열
      "R-915" -> cond(line("raw.requestParameters.policyArn", "contains", "\"Admin\"")),          // raw 경로는 equal · ip_permission 만
      "R-916" -> cond(line("requestParameters.policyArn", "equal", "\"x\"")),                     // 정규화 필드는 한 단계
      "R-917" -> cond(line("raw..policyArn", "equal", "\"x\"")),                                  // 빈 경로 조각
      "R-918" -> cond(line("dst_port", "ip_permission", """{"cidrs": ["0.0.0.0/0"], "ports": [22]}""")), // ip_permission 은 raw 에만
      "R-919" -> cond(line("raw.requestParameters", "ip_permission", """{"cidrs": [], "ports": [22]}""")),
      "R-920" -> cond(line("raw.requestParameters", "ip_permission", """{"cidrs": ["0.0.0.0/0"], "ports": [70000]}""")),
      "R-921" -> cond(line("raw.requestParameters", "ip_permission", """{"cidr": ["0.0.0.0/0"], "ports": [22]}""")),
      "R-922" -> """{"all": [{"field": "user_type", "op": "equal", "value": "Root", "on_missing": "skip"}]}""", // 줄에 모르는 키
      "R-923" -> """{"any": [{"field": "user_type", "op": "equal", "value": "Root"}]}"""          // OR 은 없다
    )
    val set = RuleSetBuilder.fromRows(row("R-002", cond(line("user_type", "equal", "\"Root\""))) +: broken.map { case (id, c) => row(id, c) })

    set.rules.map(_.id) shouldBe Vector("R-002")
    set.rejected.map(_.id) shouldBe broken.map(_._1)
    set.rejected.foreach(r => withClue(r.id) { r.reasons should not be empty })
  }

  // ---------------------------------------------------------------------------
  // 2. 연산자 하나씩
  // ---------------------------------------------------------------------------

  "equal" should "값 전체가 같을 때만 맞는다(부분 문자열 아님 · 숫자 표기 무관)" in {
    val set = rules(
      row("R-931", cond(line("user_type", "equal", "\"Root\""))),
      row("R-932", cond(line("event_count", "equal", "1.0")))
    )
    matchedIds(set, event("e1")(_.put("user_type", "Root"))) shouldBe Vector("R-931", "R-932")
    matchedIds(set, event("e2")(_.put("user_type", "RootUser"))) shouldBe Vector("R-932")
  }

  "in" should "값이 목록 가운데 하나면 맞는다" in {
    val set = rules(row("R-933", cond(line("event_name", "in", """["StopLogging", "DeleteTrail"]"""))))
    matchedIds(set, event("e1")(_.put("event_name", "DeleteTrail"))) shouldBe Vector("R-933")
    matchedIds(set, event("e2")(_.put("event_name", "UpdateTrail"))) shouldBe empty
  }

  "contains" should "문자열 안에 적은 글자가 있으면 맞는다" in {
    val set = rules(row("R-934", cond(line("url_path", "contains", "\"/ftp/\"")), sourceTypes = Vector("aws_waf")))
    matchedIds(set, event("e1", "aws_waf")(_.put("url_path", "/ftp/acquisitions.md"))) shouldBe Vector("R-934")
    matchedIds(set, event("e2", "aws_waf")(_.put("url_path", "/rest/products"))) shouldBe empty
  }

  "prefix" should "목록 가운데 하나라도 앞부분으로 시작하면 맞는다" in {
    val set = rules(row("R-935", cond(line("rule_labels", "prefix", "\"zerolog:blocked\"")), sourceTypes = Vector("aws_waf")))
    val hit = event("e1", "aws_waf") { n => val a = n.putArray("rule_labels"); a.add("awswaf:managed:x"); a.add("zerolog:blocked-ip") }
    val miss = event("e2", "aws_waf") { n => val a = n.putArray("rule_labels"); a.add("awswaf:managed:x") }
    val none = event("e3", "aws_waf") { n => n.putArray("rule_labels") } // 비어 있으면 걸린 규칙이 없다
    matchedIds(set, hit) shouldBe Vector("R-935")
    matchedIds(set, miss) shouldBe empty
    matchedIds(set, none) shouldBe empty
  }

  "연산자" should "필드는 있는데 타입이 맞지 않으면 평가 오류로 넘긴다(T-004)" in {
    val set = rules(
      row("R-941", cond(line("user", "contains", "\"admin\""))),
      row("R-942", cond(line("user", "prefix", "\"admin\""))),
      row("R-943", cond(line("dst_port", "equal", "22")))
    )
    val json = event("e1") { n => n.put("user", "admin-kim"); n.putArray("dst_port").add(22) }
    val evaluation = MinimalMatcher.evaluate(set, json).right.get
    evaluation.matched.map(_.ruleId) shouldBe Vector("R-941")
    evaluation.failed.map(_.ruleId) shouldBe Vector("R-942", "R-943") // 문자열에 prefix · 목록에 equal
  }

  "여러 줄" should "전부 맞아야 일치다(AND)" in {
    val set = rules(row("R-951", cond(line("event_name", "equal", "\"ConsoleLogin\""), line("action", "equal", "\"failure\""))))
    matchedIds(set, event("e1") { n => n.put("event_name", "ConsoleLogin"); n.put("action", "failure") }) shouldBe Vector("R-951")
    matchedIds(set, event("e2") { n => n.put("event_name", "ConsoleLogin"); n.put("action", "success") }) shouldBe empty
    matchedIds(set, event("e3") { n => n.put("event_name", "Other"); n.put("action", "failure") }) shouldBe empty
  }

  "source_types" should "다른 로그 소스의 이벤트는 조건도 보지 않는다" in {
    val set = rules(row("R-952", cond(line("action", "equal", "\"deny\"")), sourceTypes = Vector("aws_waf")))
    val evaluation = MinimalMatcher.evaluate(set, event("e1", "cloudtrail")(_.put("action", "deny"))).right.get
    evaluation.matched shouldBe empty
    evaluation.filteredOut shouldBe Vector("R-952")
  }

  // ---------------------------------------------------------------------------
  // 3. raw 경로 equal — R-004 policyArn
  // ---------------------------------------------------------------------------

  private def policyEvent(eventId: String, eventName: String, arn: String): String =
    event(eventId) { n =>
      n.put("event_name", eventName)
      n.put("raw", s"""{"eventName": "$eventName", "requestParameters": {"userName": "kim", "policyArn": "$arn"}}""")
    }

  "raw 경로 equal" should "policyArn 이 정확히 같을 때만 맞는다(R-004)" in {
    val set = rules(row("R-004", R004Condition, priority = "P1"))
    matchedIds(set, policyEvent("e1", "AttachUserPolicy", "arn:aws:iam::aws:policy/AdministratorAccess")) shouldBe Vector("R-004")
    matchedIds(set, policyEvent("e2", "AttachRolePolicy", "arn:aws:iam::aws:policy/AdministratorAccess")) shouldBe Vector("R-004")
    matchedIds(set, policyEvent("e3", "AttachUserPolicy", "arn:aws:iam::aws:policy/AdministratorAccess-Amplify")) shouldBe empty
    matchedIds(set, policyEvent("e4", "AttachUserPolicy", "arn:aws:iam::aws:policy/ReadOnlyAccess")) shouldBe empty
    matchedIds(set, policyEvent("e5", "DetachUserPolicy", "arn:aws:iam::aws:policy/AdministratorAccess")) shouldBe empty
  }

  it should "raw 가 JSON으로 읽히지 않으면 평가 오류로 넘긴다(on_missing 으로 건너뛰지 않는다)" in {
    val set = rules(row("R-004", R004Condition, priority = "P1"))
    val broken = event("e1") { n => n.put("event_name", "AttachUserPolicy"); n.put("raw", "<not json>") }
    val evaluation = MinimalMatcher.evaluate(set, broken).right.get
    evaluation.failed.map(_.ruleId) shouldBe Vector("R-004")
    evaluation.failed.head.reason should include("JSON")
    evaluation.skipped shouldBe empty
  }

  it should "앞줄이 맞지 않으면 raw 를 읽지 않는다(싼 줄을 앞에 적는 이유)" in {
    val set = rules(row("R-004", R004Condition, priority = "P1"))
    val other = event("e1") { n => n.put("event_name", "ListUsers"); n.put("raw", "<not json>") }
    val evaluation = MinimalMatcher.evaluate(set, other).right.get
    evaluation.notMatched shouldBe Vector("R-004")
    evaluation.failed shouldBe empty
  }

  // ---------------------------------------------------------------------------
  // 4. 권한 항목 검사 — R-001 (G16a-T-001 견본 표의 모양)
  // ---------------------------------------------------------------------------

  private lazy val r001 = rules(row("R-001", R001Condition, priority = "P1"))
  private def r001Hits(requestParameters: String): Boolean = matchedIds(r001, sgEvent("e", requestParameters)) == Vector("R-001")

  "권한 항목 검사" should "같은 항목에 전체 개방 대역과 관리 포트가 있으면 맞는다" in {
    r001Hits(items(item("tcp", 22, 22, v4 = Seq("0.0.0.0/0")))) shouldBe true
    r001Hits(items(item("tcp", 5140, 5140, v4 = Seq("0.0.0.0/0")))) shouldBe true
    r001Hits(items(item("tcp", 22, 22, v6 = Seq("::/0")))) shouldBe true
  }

  it should "옛 호출 방식(requestParameters 바로 아래)도 항목 하나로 본다" in {
    r001Hits("""{"groupId": "sg-0123", "ipPermissions": {}, "ipProtocol": "tcp", "fromPort": 22, "toPort": 22, "cidrIp": "0.0.0.0/0"}""") shouldBe true
    r001Hits("""{"groupId": "sg-0123", "ipPermissions": {}, "ipProtocol": "tcp", "fromPort": 443, "toPort": 443, "cidrIp": "0.0.0.0/0"}""") shouldBe false
  }

  it should "관리 포트가 아니거나 사설 대역이면 맞지 않는다" in {
    r001Hits(items(item("tcp", 443, 443, v4 = Seq("0.0.0.0/0")))) shouldBe false
    r001Hits(items(item("tcp", 22, 22, v4 = Seq("10.0.0.0/16")))) shouldBe false
  }

  it should "항목을 넘나들며 보지 않는다(22 · 사설 / 443 · 전체 개방이 섞여도 맞지 않는다)" in {
    r001Hits(items(item("tcp", 22, 22, v4 = Seq("10.0.0.0/16")), item("tcp", 443, 443, v4 = Seq("0.0.0.0/0")))) shouldBe false
    r001Hits(items(item("tcp", 443, 443, v4 = Seq("0.0.0.0/0")), item("tcp", 3389, 3389, v4 = Seq("0.0.0.0/0")))) shouldBe true
  }

  it should "포트 범위가 관리 포트와 겹치면 맞고, 안 겹치면 맞지 않는다" in {
    r001Hits(items(item("tcp", 20, 25, v4 = Seq("0.0.0.0/0")))) shouldBe true
    r001Hits(items(item("tcp", 8000, 8100, v4 = Seq("0.0.0.0/0")))) shouldBe false
    r001Hits(items(item("udp", 5141, 5142, v4 = Seq("0.0.0.0/0")))) shouldBe true
  }

  it should "모든 프로토콜(-1)은 포트를 보지 않고, ICMP 의 타입 · 코드는 포트로 보지 않는다" in {
    r001Hits(items(item("-1", -1, -1, v4 = Seq("0.0.0.0/0")))) shouldBe true
    r001Hits(items(item("-1", -1, -1, v4 = Seq("10.0.0.0/16")))) shouldBe false
    r001Hits(items(item("icmp", 22, 22, v4 = Seq("0.0.0.0/0")))) shouldBe false
    r001Hits(items(item("icmpv6", 22, 22, v6 = Seq("::/0")))) shouldBe false
  }

  it should "권한 항목이 전혀 없으면 필드 없음으로, 항목 모양이 틀리면 평가 오류로 본다" in {
    val none = MinimalMatcher.evaluate(r001, sgEvent("e1", """{"groupId": "sg-0123"}""")).right.get
    none.skipped shouldBe Vector("R-001")
    failedIds(r001, sgEvent("e2", """{"groupId": "sg-0123", "ipPermissions": {"items": "x"}}""")) shouldBe Vector("R-001")
    failedIds(r001, sgEvent("e3", items("""{"ipProtocol": "tcp", "fromPort": "스물둘", "toPort": 22, "ipRanges": {"items": [{"cidrIp": "0.0.0.0/0"}]}}"""))) shouldBe Vector("R-001")
  }

  // ---------------------------------------------------------------------------
  // 5. [수용 기준] — 로컬 Spark로 배치 한 번
  // ---------------------------------------------------------------------------

  private final class FixedRules(rows: Vector[RawRuleRow]) extends RuleRowSource {
    override def readRows(): Seq[RawRuleRow] = rows
    override def describe: String           = "고정 규칙(테스트)"
  }

  /** 배치 하나를 돌리고 `alerts.new` · DLQ에 쓸 값을 모은다. */
  private def runBatch(rows: Vector[RawRuleRow], events: Seq[String]): (Vector[String], Vector[String]) = {
    implicit val encoder = Encoders.STRING
    val loader      = new RuleLoader(new FixedRules(rows), new AlarmSink.TestLog)
    val broadcaster = new RuleBroadcaster(spark)
    val alerts      = mutable.ArrayBuffer.empty[String]
    val dlq         = mutable.ArrayBuffer.empty[String]
    val write: DetectJob.AlertWrite  = (df: DataFrame, _: Long) => df.collect().foreach((r: Row) => alerts += r.getString(1))
    val writeDlq: DetectJob.DlqWrite = (df: DataFrame, _: Long) => df.collect().foreach((r: Row) => dlq += r.getString(1))
    try DetectJob.processBatch({ val rules = new RuleRefresher(loader, 60000L); rules.tick(); rules }, broadcaster, spark.createDataset(events).toDF("json"), 0L, write, writeDlq)
    finally broadcaster.release()
    (alerts.toVector, dlq.toVector)
  }

  "G06a-T-002 [수용 기준]" should "test_detect_condition_requires_all_lines — 두 줄 가운데 한 줄만 맞는 이벤트는 알림 0건" in {
    val twoLines = row("R-961", cond(line("event_name", "equal", "\"ConsoleLogin\""), line("action", "equal", "\"failure\"")))
    val oneLineOnly = event("e-one-line") { n => n.put("event_name", "ConsoleLogin"); n.put("action", "success") }

    val (alerts, dlq) = runBatch(Vector(twoLines), Seq(oneLineOnly))
    alerts shouldBe empty
    dlq shouldBe empty
  }

  it should "test_detect_list_operator_matches_prefix — 목록 값 셋 가운데 하나가 앞부분으로 시작하면 그 규칙의 알림 1건" in {
    val prefixRule = row("R-962", cond(line("rule_labels", "prefix", "\"zerolog:blocked\"")), sourceTypes = Vector("aws_waf"), groupBy = "src_ip")
    val threeLabels = event("e-labels", "aws_waf") { n =>
      n.put("src_ip", "203.0.113.7")
      val a = n.putArray("rule_labels")
      a.add("awswaf:managed:aws:core-rule-set:CrossSiteScripting_Body")
      a.add("awswaf:managed:aws:sql-database:SQLi_QueryArguments")
      a.add("zerolog:blocked-ip")
    }

    val (alerts, dlq) = runBatch(Vector(prefixRule), Seq(threeLabels))
    alerts.size shouldBe 1
    mapper.readTree(alerts.head).get("rule_id").asText() shouldBe "R-962"
    dlq shouldBe empty
  }
}
