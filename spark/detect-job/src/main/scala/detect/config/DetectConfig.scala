package detect.config

import org.apache.spark.sql.streaming.Trigger

import java.util.Locale
import scala.collection.mutable.ListBuffer
import scala.util.Try

/** 탐지 모델의 실행 설정값을 담아두는 데이터 클래스
 * 자바의 DTO처럼 값만 담는 불변클래스로써 작동 */
final case class DetectConfig(
  master: String,             // 연결할 Spark를 돌릴 위치를 정한다. local => CPU, 클러스터 => 마스터 URL
  kafkaBootstrap: String,     // Kafka 브로커에 처음 접속할 주소 ( 전체 지도를 받아오기 위함 )
  sourceTopic: String,        // 정규화된 로그 이벤트를 읽어 올 Kafka 토픽 이름
  alertTopic: String,         // 규칙에 걸린 탐지 결과(알림)를 내보낼 Kafka 토픽 이름
  dlqTopic: String,           // 평가 오류(RULE_ERROR)를 보낼 정규화 후 DLQ 토픽 이름(logs.dlq.post-normalize) — 기본값 없이 배포 설정으로 받는다
  rulesChangedTopic: String,  // 규칙 변경 신호(rules_changed)를 받을 토픽 — 02-2의 rules.changed(ADR-179)
  db: DbSettings,             // 탐지 규칙(detect_rules)을 읽어 올 PostgreSQL 접속 정보(URL, 계정, 비밀번호, 타임아웃)를 묶어 놓은 객체
  checkpointDir: String,      // Spark 스트리밍이 Kafka 어디까지 읽었는지(offset) 북마크를 저장하는 폴더
  triggerInterval: String,    // 몇 초마다 Kafka를 확인해서 마이크로배치를 한 번씩 돌릴지 정하는 실행 주기
  startingOffsets: String,    // 체크포인트가 비어 있는 완전 첫 실행일 때, 읽을 Kafka의 지점
  ruleWaitMillis: Long,       // 앱을 처음 켰는데 규칙 DB가 안 닿을 때(콜드 스타트), 이벤트를 버리지 않고 최대 몇 ms까지 기다리며 재시도할지 정하는 대기 한도
  logLevel: String,           // Spark 프레임워크 자체의 로그 출력 레벨(INFO·WARN·ERROR)을 제어
  maxOffsetsPerTrigger: Long, // 마이크로배치 한 번에 Kafka에서 최대 몇 건까지 읽을지 — 잠겼다 켰을 때 밀린 로그가 몰려 메모리가 터지는(OOM) 일을 막는다
  failOnDataLoss: Boolean     // Kafka가 오프셋 구간을 이미 지워 읽을 수 없을 때(데이터 유실) 작업을 실패시킬지, 건너뛰고 계속할지
) {
  def describe:String =
    s"""
       |  Spark master     : $master
       |  Kafka            : $kafkaBootstrap ( 읽는 Kafka : $sourceTopic, 쓰는 Kafka : $alertTopic, DLQ : $dlqTopic, 명령 : $rulesChangedTopic)
       |  규칙 DB           : ${db.describe}
       |  체크포인트         : $checkpointDir
       |  트리거            : $triggerInterval (startOffsets=$startingOffsets)
       |  규칙대기한도       : ${ruleWaitMillis}ms
       |  배치당 최대 읽기    : ${maxOffsetsPerTrigger}건 (failOnDataLoss=$failOnDataLoss)
       |  """.stripMargin

  /** 로그 · 예외 문구에 이 설정이 통째로 실려도 비밀번호가 남지 않게 한다. */
  override def toString: String =
    s"DetectConfig(master=$master, kafkaBootstrap=$kafkaBootstrap, sourceTopic=$sourceTopic, alertTopic=$alertTopic, dlqTopic=$dlqTopic, commandTopic=$rulesChangedTopic, " +
      s"db=${db.describe}, checkpointDir=$checkpointDir, triggerInterval=$triggerInterval, startingOffsets=$startingOffsets, " +
      s"ruleWaitMillis=$ruleWaitMillis, logLevel=$logLevel, maxOffsetsPerTrigger=$maxOffsetsPerTrigger, " +
      s"failOnDataLoss=$failOnDataLoss, password=***)"
}

object DetectConfig {

  private val ValidLogLevels =
    Set( "ALL", "OFF", "TRACE", "DEBUG", "INFO", "WARN", "ERROR", "FATAL" )

  /** Spark의 기본 설정을 받아들인다. ( 환경변수를 이용함, local에서는 default 값을 이용 )
   * (DB를 기다리기 전, 프로세스 시작 직후에 걸러내는 것이 목적이다) */
  def fromEnv(env: Map[String, String] = sys.env): DetectConfig = {
    val errors = ListBuffer.empty[String]

    // 값을 key(보통 환경 변수)가 있다면 key로, 없다면 default을 사용한다.
    def get(key: String, default: String): String =
      env.get(key).map(_.trim).filter(_.nonEmpty).getOrElse(default)

    // 기본값이 존재하지 않는 값을 사용한다. 만약 없거나 찾지못하면 " " 을 사용하여 적어두고 오류에 적어둔다.
    def required(key: String): String =
      env.get(key).map(_.trim).filter(_.nonEmpty).getOrElse {
        errors += s"$key: 필수 값이 없다"
        ""
      }

    // min과 max(기본값 존재)를 설정하여 해당 범위내 Long으로써 사용한다.
    def getLong(key: String, default: Long, min: Long, max: Long = Long.MaxValue): Long = {
      val raw = get(key, default.toString)
      Try(raw.toLong).toOption match {
        case None =>
          errors += s"$key: 숫자가 아니다 (받은 값: $raw)"; default
        case Some(v) if v < min || v > max =>
          errors += s"$key: $min ~ $max 범위여야 한다 (받은 값: $v)"; default
        case Some(v) => v
      }
    }

    // boolean 형식만 값을 받아 사용한다.
    def getBool(key: String, default: Boolean): Boolean =
      get(key, default.toString).toLowerCase(Locale.ROOT) match {
        case "true"  => true
        case "false" => false
        case other   => errors += s"$key: true 또는 false여야 한다 (받은 값: $other)"; default
      }

    // allowed 배열 중 하나여야 한다는 제약을 걸어 사용한다.
    def getOneOf(key: String, default: String, allowed: Set[String],
                 normalize: String => String = identity): String =
    {
      val v = normalize(get(key, default))
      if (allowed.contains(v)) v
      else {
        errors += s"$key: ${allowed.toSeq.sorted.mkString(", ")} 중 하나여야 한다 (받은 값: $v)"
        default
      }
    }

    // Kafka에서 처음 읽기 시작할 지점을 정할 때 사용하며 체크포인트가 없는 첫 실행에만 사용
    def getStartingOffsets(key: String, default: String): String = {
      val v     = get(key, default)
      val lower = v.toLowerCase(Locale.ROOT)
      if (lower == "earliest" || lower == "latest") lower
      else if (v.startsWith("{")) v
      else {
        errors += s"$key: earliest, latest 또는 JSON({...})이어야 한다 (받은 값: $v)"
        default
      }
    }

    // 체크포인트 폴더 — /tmp는 파드를 다시 만들 때 사라져 어디까지 읽었는지 잃는다. 배포에서는 PVC 경로를 넣는다
    def getCheckpointDir(key: String, default: String): String = {
      val v    = get(key, default)
      val path = v.stripPrefix("file:").replaceAll("/+", "/")
      if (path == "/tmp" || path.startsWith("/tmp/"))
        errors += s"$key: /tmp 아래에 둘 수 없다 — 재시작하면 사라진다 (받은 값: $v)"
      v
    }

    // 배치 주기를 설정한다.
    def getTrigger(key: String, default: String): String = {
      val v = get(key, default)
      if (Try(Trigger.ProcessingTime(v)).isFailure) {
        errors += s"""$key: "5 seconds" 같은 형식이어야 한다 (받은 값: $v)"""
        default
      } else v
    }

    // 탐지모델의 연결 및 기본 설정 요소들
    val config = DetectConfig(
      master = get("DETECT_SPARK_MASTER", "local[*]"),
      kafkaBootstrap = get("DETECT_KAFKA_BOOTSTRAP", "localhost:9092"),
      sourceTopic = get("DETECT_SOURCE_TOPIC", "logs.normalized"),
      alertTopic = get("DETECT_ALERT_TOPIC", "alerts.new"),
      dlqTopic = required("DETECT_DLQ_TOPIC"),
      rulesChangedTopic = get("DETECT_COMMAND_TOPIC", "rules.changed"),
      db = DbSettings(
        url = get("DETECT_DB_URL", "jdbc:postgresql://localhost:5432/zerolog"),
        user = get("DETECT_DB_USER", "detect_job"),
        password = required("DETECT_DB_PASSWORD"),
        connectTimeoutSeconds = getLong("DETECT_DB_TIMEOUT_SECONDS", 5, 1, 300).toInt
      ),
      checkpointDir = getCheckpointDir("DETECT_CHECKPOINT", s"${sys.props("user.home")}/.detect-job/checkpoint"),
      triggerInterval = getTrigger("DETECT_TRIGGER", "0 seconds"),
      startingOffsets = getStartingOffsets("DETECT_STARTING_OFFSETS", "earliest"),
      ruleWaitMillis = getLong("DETECT_RULE_WAIT_SECONDS", 60, 1, 3600) * 1000L,
      logLevel = getOneOf("DETECT_LOG_LEVEL", "WARN", ValidLogLevels, _.toUpperCase(Locale.ROOT)),
      maxOffsetsPerTrigger = getLong("DETECT_MAX_OFFSETS_PER_TRIGGER", 10000, 1),
      failOnDataLoss = getBool("DETECT_FAIL_ON_DATA_LOSS", true)
    )

    if (errors.nonEmpty)
      throw new IllegalArgumentException(
        "설정 오류 " + errors.size + "건:\n" + errors.map("  - " + _).mkString("\n"))

    config
  }
}