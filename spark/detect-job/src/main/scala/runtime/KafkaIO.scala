package spark.detectmodel.detect.runtime

import org.apache.spark.sql.{DataFrame, SparkSession}

import spark.detectmodel.detect.job.DetectConfig

/**
 * Kafka와 주고받는 입출력을 한 곳에 모아 둔 곳.
 *
 * - 읽기(`source`): 정규화된 로그 토픽(`logs.normalized`)을 실시간 스트림으로 열어, 메시지 값(로그 JSON 원문)을
 *   `json` 이라는 한 칸짜리 표로 바꿔 준다. 뒤쪽(`DetectJob`)은 이 `json` 칸만 알면 된다.
 * - 쓰기(`write`): 탐지 결과 표(`key` · `value`)를 알림 토픽(`alerts.new`)으로 내보낸다.
 *
 * 두 함수 모두 토픽에 쓸 뿐, 규칙이나 판정은 모른다(그 일은 `DetectJob` · `MinimalMatcher`가 맡는다).
 * 그래서 Kafka 접속 옵션이 바뀌어도 고칠 곳은 이 파일 하나뿐이다.
 */
object KafkaIO {

  /**
   * 설정된 Kafka 토픽(`config.sourceTopic`)에서 실시간 로그 스트림을 열어 `json` 칸만 꺼낸다.
   *
   * 옵션 두 가지(`maxOffsetsPerTrigger` · `failOnDataLoss`)는 "한 번에 너무 많이 읽지 않기"와
   * "읽을 수 없는 구간을 만났을 때 어떻게 할지"를 정하는 값으로, 둘 다 `DetectConfig`에서 온다.
   */
  def source(spark: SparkSession, config: DetectConfig): DataFrame =
    spark.readStream
      .format("kafka")
      .option("kafka.bootstrap.servers", config.kafkaBootstrap)   // 접속할 Kafka 브로커 주소
      .option("subscribe", config.sourceTopic)                    // 읽어 올 원본 로그 토픽
      .option("startingOffsets", config.startingOffsets)          // 체크포인트가 없을 때(첫 실행) 어디서부터 읽을지
      .option("maxOffsetsPerTrigger", config.maxOffsetsPerTrigger.toString)  // 배치 1회당 최대 읽기 건수 — 밀린 로그가 몰려 메모리가 터지는 것을 막는다
      .option("failOnDataLoss", config.failOnDataLoss.toString)   // 오프셋 구간이 이미 지워졌을 때 중단(true)할지 건너뛰고 계속(false)할지
      .load()
      .selectExpr("CAST(value AS STRING) AS json")                // Kafka 메시지 값(바이트)을 문자열 JSON으로 — 뒤쪽 대조기는 이 칸만 본다

  /**
   * 탐지 결과 표(`key` · `value` 칸)를 Kafka 알림 토픽으로 내보낸다.
   *
   * `foreachBatch` 안에서 배치 하나(이미 모아 둔 표)에 대고 부르므로 스트리밍 쓰기가 아니라 일반 쓰기(`write`)다.
   * `key`는 `rule_id|group값`이라 같은 규칙 · 같은 그룹의 알림이 같은 파티션으로 가서 순서가 유지된다.
   */
  def write(alerts: DataFrame, bootstrap: String, topic: String): Unit =
    alerts.write
      .format("kafka")
      .option("kafka.bootstrap.servers", bootstrap)   // 접속할 Kafka 브로커 주소
      .option("topic", topic)                         // 내보낼 알림 토픽(alerts.new)
      .save()
}
