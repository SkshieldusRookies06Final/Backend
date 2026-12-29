package detect.runtime
import detect.config.DetectConfig

import org.apache.spark.sql.{DataFrame, SparkSession}


/** Kafka와 주고받는 입출력을 한 곳에 모아 둔 곳
 *
 * 읽기(`readSource`)
 * [logs.normalized]을 실시간 스트림으로 열어, 메시지 값(로그 JSON 원문)을 `json` 이라는 한 칸짜리 표로 바꿔 준다.
 *
 * 쓰기(`write`)
 * [`key` · `value`] 표를 토픽 하나로 내보낸다
 */
object KafkaIO {

  /** 설정된 kafka 토픽(config.sourceTopic)에서 실시간 로그 스트림을 열어 json 칸만 꺼낸다.
   *
   * 옵션 두 가지(`maxOffsetsPerTrigger` · `failOnDataLoss`)는 "한 번에 너무 많이 읽지 않기"와
   * "읽을 수 없는 구간을 만났을 때 어떻게 할지"를 정하는 값으로, 둘 다 `DetectConfig`에서 온다.
   */
  def readSource(spark: SparkSession, config: DetectConfig): DataFrame =
    spark.readStream
      .format("kafka")
      .option("kafka.bootstrap.servers", config.kafkaBootstrap)                 // 접속할 Kafka 브로커 주소
      .option("subscribe", config.sourceTopic)                                  // 읽어 올 원본 로그 토픽
      .option("startingOffsets", config.startingOffsets)                        // 체크포인트가 없을 때(첫 실행) 어디서부터 읽을지
      .option("maxOffsetsPerTrigger", config.maxOffsetsPerTrigger.toString)     // 배치 1회당 최대 읽기 건수 — 밀린 로그가 몰려 메모리가 터지는 것을 막는다
      .option("failOnDataLoss", config.failOnDataLoss.toString)                 // 오프셋 구간이 이미 지워졌을 때 중단(true)할지 건너뛰고 계속(false)할지
      .load()
      .selectExpr("CAST(value AS STRING) AS json")                              // Kafka 메시지 값(바이트)을 문자열 JSON으로 — 뒤쪽 대조기는 이 칸만 본다

  /**
   * 규칙 변경 토픽(`config.rulesChangedTopic`)을 `value` 문자열 한 칸으로 연다 — 규칙 변경 신호를 받는 쪽(`DetectJob.main`)이 쓴다.
   *
   * 배치당 메시지 수와 메시지당 글자 수에 상한을 둔다(`RuleCommands.MaxMessagesPerBatch` · `MaxMessageChars`) — 받은 값을 드라이버로
   * 모으므로, 누가 토픽에 많이 · 길게 넣어도 드라이버 메모리가 한없이 늘어 탐지 작업이 멈추지 않게 한다. 넘친 것은 다음 배치들이 읽는다.
   *
   * 체크포인트가 없는 첫 실행은 `earliest`부터 읽는다. `latest`면 규칙을 읽은 뒤 이 질의가 뜨기 전에 온 신호를 놓친다.
   * 지난 신호까지 읽어도 "다시 읽어라"뿐이라 결과는 같다.
   * 체크포인트가 있으면 꺼져 있던 동안 온 신호부터 이어 읽는다(다시 읽기 한 번이 더 생길 뿐 결과는 같다).
   */
  def rulesChangedSource(spark: SparkSession, config: DetectConfig): DataFrame =
    spark.readStream
      .format("kafka")
      .option("kafka.bootstrap.servers", config.kafkaBootstrap)
      .option("subscribe", config.rulesChangedTopic)
      .option("startingOffsets", "earliest")
      .option("failOnDataLoss", "false")   // 지워진 신호 때문에 탐지를 멈추지 않는다 — 신호가 지워질 만큼 오래 꺼져 있었으면 다시 뜰 때 DB에서 규칙 전체를 읽으므로 잃는 것이 없다
      .option("maxOffsetsPerTrigger", RuleCommands.MaxMessagesPerBatch.toString)
      .load()
      .selectExpr(s"substring(CAST(value AS STRING), 1, ${RuleCommands.MaxMessageChars + 1}) AS value")   // 상한보다 한 글자 더 — 넘친 것을 알아보게

  /**
   * `key` · `value` 칸의 표를 Kafka 토픽 하나로 내보낸다(알림 토픽 · DLQ 둘 다 이 함수로 쓴다).
   *
   * `foreachBatch` 안에서 배치 하나(이미 모아 둔 표)에 대고 부르므로 스트리밍 쓰기가 아니라 일반 쓰기(`write`)다.
   * 알림의 `key`는 `rule_id|group값`이라 같은 규칙 · 같은 그룹의 알림이 같은 파티션에 모인다(쓰는 순서까지 보장하지는 않는다).
   */
  def write(alerts: DataFrame, bootstrap: String, topic: String): Unit =
    alerts.write
      .format("kafka")
      .option("kafka.bootstrap.servers", bootstrap)
      .option("topic", topic)
      .save()
}
