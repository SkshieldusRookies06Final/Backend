package spark.detectmodel.detect.controller

import java.util.Locale


/**
 * 탐지 모델의 실행 설정값을 담아두는 데이터 클래스
 * 자바의 DTO처럼 값만 담는 불변클래스로써 작동
 */
final case class DetectConfig(
   master: String,            // 연결할 Spark를 돌릴 위치를 정한다. local => CPU, 클러스터 => 마스터 URL
   kafkaBootstrap: String,    // Kafka 브로커에 처음 접속할 주소 ( 전체 지도를 받아오기 위함 )
   sourceTopic: String,       // 정규화된 로그 이벤트를 읽어 올 Kafka 토픽 이름
   alertTopic: String,        // 규칙에 걸린 탐지 결과(알림)를 내보낼 Kafka 토픽 이름
   db: DbSettings,            // 탐지 규칙(detect_rules)을 읽어 올 PostgreSQL 접속 정보(URL, 계정, 비밀번호, 타임아웃)를 묶어 놓은 객체
   checkpointDir: String,     // Spark 스트리밍이 Kafka 어디까지 읽었는지(offset) 북마크를 저장하는 폴더
   triggerInterval: String,   // 몇 초마다 Kafka를 확인해서 마이크로배치를 한 번씩 돌릴지 정하는 실행 주기
   startingOffsets: String,   // 체크포인트가 비어 있는 완전 첫 실행일 때, 읽을 Kafka의 지점
   ruleWaitMillis: Long,      // 앱을 처음 켰는데 규칙 DB가 안 닿을 때(콜드 스타트), 이벤트를 버리지 않고 최대 몇 ms까지 기다리며 재시도할지 정하는 대기 한도
   logLevel: String           // Spark 프레임워크 자체의 로그 출력 레벨(INFO·WARN·ERROR)을 제어
) {
  def describe:String =
    s"""로컬 설정
       |  Spark master     : $master
       |  Kafka            : $kafkaBootstrap ( 읽는 Kafka : $sourceTopic, 쓰는 Kafka : $alertTopic)
       |  규칙 DB           : ${db.describe}
       |  체크포인트         : $checkpointDir
       |  트리거            : $triggerInterval (startOffsets=$startingOffsets)
       |  규칙대기한도       : ${ruleWaitMillis}ms
       |  """.stripMargin
}

object DetectConfig {
  def fromEnv(env: Map[String, String] = sys.env): DetectConfig = {
    def get(key: String, default: String): String = env.get(key).map(_.trim).filter(_.nonEmpty).getOrElse(default)

    DetectConfig(
      master = get("DETECT_SPARK_MASTER", "local[*]"),
      kafkaBootstrap = get("DETECT_KAFKA_BOOTSTRAP", "localhost:9092"),
      sourceTopic = get("DETECT_SOURCE_TOPIC", "logs.normalized"),
      alertTopic = get("DETECT_ALERT_TOPIC", "alerts.new"),
      db = DbSettings(
        url = get("DETECT_DB_URL", "jdbc:postgresql://localhost:5432/zerolog"),
        user = get("DETECT_DB_USER", "zerolog"),
        password = get("DETECT_DB_PASSWORD", "zerolog"),
        connectTimeoutSeconds = get("DETECT_DB_TIMEOUT_SECONDS", "5").toInt
      ),
      checkpointDir = get("DETECT_CHECKPOINT", "./checkpoint/detect"),
      triggerInterval = get("DETECT_TRIGGER", "5 seconds"),
      startingOffsets = get("DETECT_STARTING_OFFSETS", "earliest"),
      ruleWaitMillis = get("DETECT_RULE_WAIT_SECONDS", "60").toLong * 1000L,
      logLevel = get("DETECT_LOG_LEVEL", "WARN").toUpperCase(Locale.ROOT),
      maxOffsetsPerTrigger = get("DETECT_MAX_OFFSETS_PER_TRIGGER", "10000").toLong,
      failOnDataLoss = get("DETECT_FAIL_ON_DATA_LOSS", "false").toBoolean
    )
  }
}