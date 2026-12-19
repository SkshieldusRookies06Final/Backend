package detect.config

import org.apache.spark.sql.streaming.Trigger

import java.util.Locale
import scala.collection.mutable.ListBuffer
import scala.util.Try

/**
 * 탐지 모델의 실행 설정값을 담아두는 데이터 클래스
 * 자바의 DTO처럼 값만 담는 불변클래스로써 작동
 */
final case class DetectConfig(
   master: String,                // 연결할 Spark를 돌릴 위치를 정한다. local => CPU, 클러스터 => 마스터 URL
   kafkaBootstrap: String,        // Kafka 브로커에 처음 접속할 주소 ( 전체 지도를 받아오기 위함 )
   sourceTopic: String,           // 정규화된 로그 이벤트를 읽어 올 Kafka 토픽 이름
   alertTopic: String,            // 규칙에 걸린 탐지 결과(알림)를 내보낼 Kafka 토픽 이름
   dlqTopic: String,              // 평가 오류(RULE_ERROR)를 보낼 정규화 후 DLQ 토픽 이름(logs.dlq.post-normalize) — 기본값 없이 배포 설정으로 받는다
   commandTopic: String,          // 규칙 변경 신호(rules_changed)를 받을 명령 토픽 — 임시 이름 kafka.command
   db: DbSettings,                // 탐지 규칙(detect_rules)을 읽어 올 PostgreSQL 접속 정보(URL, 계정, 비밀번호, 타임아웃)를 묶어 놓은 객체
   checkpointDir: String,         // Spark 스트리밍이 Kafka 어디까지 읽었는지(offset) 북마크를 저장하는 폴더
   triggerInterval: String,       // 몇 초마다 Kafka를 확인해서 마이크로배치를 한 번씩 돌릴지 정하는 실행 주기
   startingOffsets: String,       // 체크포인트가 비어 있는 완전 첫 실행일 때, 읽을 Kafka의 지점
   ruleWaitMillis: Long,          // 앱을 처음 켰는데 규칙 DB가 안 닿을 때(콜드 스타트), 이벤트를 버리지 않고 최대 몇 ms까지 기다리며 재시도할지 정하는 대기 한도
   ruleSafetyReloadMillis: Long,  // 신호가 없어도 이만큼 지나면 규칙을 한 번 다시 읽는다(신호를 놓쳤을 때의 안전망)
   logLevel: String,              // Spark 프레임워크 자체의 로그 출력 레벨(INFO·WARN·ERROR)을 제어
   maxOffsetsPerTrigger: Long,    // 마이크로배치 한 번에 Kafka에서 최대 몇 건까지 읽을지 — 잠겼다 켰을 때 밀린 로그가 몰려 메모리가 터지는(OOM) 일을 막는다
   failOnDataLoss: Boolean        // Kafka가 오프셋 구간을 이미 지워 읽을 수 없을 때(데이터 유실) 작업을 실패시킬지, 건너뛰고 계속할지
) {
  def describe:String =
    s"""로컬 설정
       |  Spark master     : $master
       |  Kafka            : $kafkaBootstrap ( 읽는 Kafka : $sourceTopic, 쓰는 Kafka : $alertTopic, DLQ : $dlqTopic, 명령 : $commandTopic)
       |  규칙 DB           : ${db.describe}
       |  체크포인트         : $checkpointDir
       |  트리거            : $triggerInterval (startOffsets=$startingOffsets)
       |  규칙대기한도       : ${ruleWaitMillis}ms (안전망 재읽기 ${ruleSafetyReloadMillis}ms마다)
       |  배치당 최대 읽기    : ${maxOffsetsPerTrigger}건 (failOnDataLoss=$failOnDataLoss)
       |  """.stripMargin

  /** 로그 · 예외 문구에 이 설정이 통째로 실려도 비밀번호가 남지 않게 한다. */
  override def toString: String =
    s"DetectConfig(master=$master, kafkaBootstrap=$kafkaBootstrap, sourceTopic=$sourceTopic, alertTopic=$alertTopic, dlqTopic=$dlqTopic, commandTopic=$commandTopic, " +
      s"db=${db.describe}, checkpointDir=$checkpointDir, triggerInterval=$triggerInterval, startingOffsets=$startingOffsets, " +
      s"ruleWaitMillis=$ruleWaitMillis, ruleSafetyReloadMillis=$ruleSafetyReloadMillis, logLevel=$logLevel, maxOffsetsPerTrigger=$maxOffsetsPerTrigger, " +
      s"failOnDataLoss=$failOnDataLoss, password=***)"
}

object DetectConfig {

  private val ValidLogLevels =
    Set("ALL", "DEBUG", "ERROR", "FATAL", "INFO", "OFF", "TRACE", "WARN")

  /**
   * 환경 변수로 설정을 만든다. 틀린 값은 모아 두었다가 한 번에 알리고 멈춘다.
   * (DB를 기다리기 전, 프로세스 시작 직후에 걸러내는 것이 목적이다)
   */
  def fromEnv(env: Map[String, String] = sys.env): DetectConfig = {
    val errors = ListBuffer.empty[String]

    def get(key: String, default: String): String =
      env.get(key).map(_.trim).filter(_.nonEmpty).getOrElse(default)

    def required(key: String): String =
      env.get(key).map(_.trim).filter(_.nonEmpty).getOrElse {
        errors += s"$key: 필수 값이 없다"
        ""   // 자리표시자 — 맨 아래에서 errors를 확인해 던지므로 이 값은 쓰이지 않는다
      }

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

    def getBool(key: String, default: Boolean): Boolean =
      get(key, default.toString).toLowerCase(Locale.ROOT) match {
        case "true"  => true
        case "false" => false
        case other   => errors += s"$key: true 또는 false여야 한다 (받은 값: $other)"; default
      }

    def getOneOf(key: String, default: String, allowed: Set[String],
                 normalize: String => String = identity): String = {
      val v = normalize(get(key, default))
      if (allowed.contains(v)) v
      else {
        errors += s"$key: ${allowed.toSeq.sorted.mkString(", ")} 중 하나여야 한다 (받은 값: $v)"
        default
      }
    }

    def getStartingOffsets(key: String, default: String): String = {
      val v     = get(key, default)
      val lower = v.toLowerCase(Locale.ROOT)
      if (lower == "earliest" || lower == "latest") lower
      else if (v.startsWith("{")) v   // 파티션별 오프셋을 지정하는 JSON
      else {
        errors += s"$key: earliest, latest 또는 JSON({...})이어야 한다 (받은 값: $v)"
        default
      }
    }

    def getTrigger(key: String, default: String): String = {
      val v = get(key, default)
      if (Try(Trigger.ProcessingTime(v)).isFailure) {
        errors += s"""$key: "5 seconds" 같은 형식이어야 한다 (받은 값: $v)"""
        default
      } else v
    }

    val config = DetectConfig(
      master = get("DETECT_SPARK_MASTER", "local[*]"),
      kafkaBootstrap = get("DETECT_KAFKA_BOOTSTRAP", "localhost:9092"),
      sourceTopic = get("DETECT_SOURCE_TOPIC", "logs.normalized"),
      alertTopic = get("DETECT_ALERT_TOPIC", "alerts.new"),
      dlqTopic = required("DETECT_DLQ_TOPIC"),               // 정규화 후 DLQ(logs.dlq.post-normalize) — 기본값 없이 꼭 받는다(ADR 27행)
      commandTopic = get("DETECT_COMMAND_TOPIC", "kafka.command"),   // 규칙 변경 신호 — 이름이 임시라 배포 설정에서 바꿀 수 있게 둔다
      db = DbSettings(
        url = get("DETECT_DB_URL", "jdbc:postgresql://localhost:5432/zerolog"),
        user = get("DETECT_DB_USER", "detect_job"),
        password = required("DETECT_DB_PASSWORD"),
        connectTimeoutSeconds = getLong("DETECT_DB_TIMEOUT_SECONDS", 5, 1, 300).toInt
      ),
      checkpointDir = get("DETECT_CHECKPOINT", s"${sys.props("user.home")}/.detect-job/checkpoint"),
      triggerInterval = getTrigger("DETECT_TRIGGER", "5 seconds"),
      startingOffsets = getStartingOffsets("DETECT_STARTING_OFFSETS", "earliest"),
      ruleWaitMillis = getLong("DETECT_RULE_WAIT_SECONDS", 60, 1, 3600) * 1000L,
      ruleSafetyReloadMillis = getLong("DETECT_RULE_SAFETY_RELOAD_SECONDS", 300, 10, 86400) * 1000L,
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
