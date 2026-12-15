package spark.detectmodel.detect.controller

import org.apache.spark.sql.{DataFrame, SparkSession}
import org.apache.spark.sql.functions.{col, concat_ws, get_json_object, udf}
import org.apache.spark.sql.streaming.Trigger

/**
 * Kafka에서 이벤트를 받아 규칙에 대어 보고, 걸린 것만 알림 토픽으로 내보낸다.
 *
 * 규칙은 일정 시간마다가 아니라 **매 마이크로배치마다** 다시 로드한다.
 * 그래야 규칙을 고친 뒤 다음 배치(몇 초 뒤)부터 바로 반영된다 — 재시작을 기다리지 않아도 된다.
 * 다만 브로드캐스트(executor로 규칙을 내려보내는 일)는 **서명이 바뀌었을 때만** 한다.
 * 여기서 서명이란, DB 규칙 행을 다 읽어 id순으로 정리해서 만든 SHA-256 해시다.
 * 값이 변경되지 않으면 서명이 같으므로, "바뀐 것이 없으면 다시 내보내지 않는다"는 판단이 값 하나로 끝난다.
 */
object Detectjob {
  type AlertWrite = (DataFrame, Long) => Unit

  /** 운영용 알림 쓰기 — 만들어진 알림 DataFrame을 Kafka 알림 토픽으로 보낸다(배치 번호는 쓰지 않는다). */
  def kafkaWriter(bootstrap: String, topic: String): AlertWrite =
    (alerts : DataFrame, _: Long) => KafkaIO.write(alerts, bootstrap, topic)

  def processBatch(
                    spark : SparkSession,
                    loader: RuleLoader,
                    broadcaster : RuleBroadcaster,
                    batch :DataFrame,
                    batchId: Long,
                    ruleWaitMillis: Long,
                    write: AlertWrite
                  ): BatchOutcome = {
    val (ruleSet, changed, kept) = loader.refresh() match {
      case RefreshResult.Loaded(rules, changed) =>
        (rules, changed, false)
      case RefreshResult.KeptLastKnownGood(rules, _) =>
        (rules, false, true)
      case RefreshResult.ColdStart(_) =>
        (loader.awaitRules(ruleWaitMillis), false, false)
    }

    val (broadcastRules, redeployed) = broadcaster.acquire(ruleSet)


    val detect =
      udf((eventJson: String) => MinimalMatcher.evaluateAndDraft(broadcastRules.value, eventJson).orNull)
        .asNondeterministic()


    val alerts = batch
      .select(col("json"))
      .where(col("json").isNotNull)
      .select(detect(col("json")).as("alert"))
      .where(col("alert").isNotNull)
      .select(

        concat_ws("|", get_json_object(col("alert"), "$.rule_id"), get_json_object(col("alert"), "$.group.value"))
          .as("key"),
        col("alert").as("value")
      )

    write(alerts, batchId)

    BatchOutcome(
      batchId = batchId,
      ruleSet = ruleSet,
      rulesChanged = changed,
      redeployed = redeployed,
      keptLastKnownGood = kept
    )
  }

  /** 실행 진입점 — 설정 읽기 → 세션 만들기 → 규칙 한 번 읽기 → 스트리밍 시작 → 끝날 때까지 대기. */
  def main(args: Array[String]): Unit = {
    val config = DetectConfig.fromEnv()   // 환경변수(없으면 기본값)로 설정을 모은다

    val spark = SparkSessions.create(config)   // 플랫폼 우회 설정까지 여기서 처리된다

    spark.sparkContext.setLogLevel(config.logLevel)   // Spark 자체 로그 소음을 설정대로 조절
    println(config.describe)                          // 어떤 설정으로 도는지 시작할 때 한 번 찍는다

    val loader = new RuleLoader(new JdbcRuleRowSource(config.db), AlarmSink.Slf4j)   // 운영용: DB에서 읽고, 경보는 로그로
    val broadcaster = new RuleBroadcaster(spark)

    val first = loader.awaitRules(config.ruleWaitMillis)
    println(s"규칙 ${first.size}개를 읽었다 — 서명 ${first.signature}")
    println(s"  규칙 번호: ${first.ruleIds.mkString(", ")}")

    if (first.rejected.nonEmpty)
      println(s"  형식이 틀려 뺀 행 ${first.rejected.size}개: ${first.rejected.map(_.id).mkString(", ")}")

    val source = KafkaIO.source(spark, config)

    val write = kafkaWriter(config.kafkaBootstrap, config.alertTopic)

    val query = source.writeStream
      .foreachBatch { (batch: DataFrame, batchId: Long) =>
        val outcome =
          try processBatch(spark, loader, broadcaster, batch, batchId, config.ruleWaitMillis, write)
          catch {
            case e: Throwable =>
              println(s"[batch $batchId] 실패 — ${e.getMessage}")
              throw e
          }
        val stats = loader.stats
        println(
          s"[batch $batchId] 규칙 ${outcome.ruleSet.size}개 · 서명 ${outcome.ruleSet.signature.take(12)}… · " +
            s"바뀜=${outcome.rulesChanged} · 재배포=${outcome.redeployed} · 출처=${outcome.ruleSet.source} · " +
            s"(재읽기 ${stats.reloads} · 서명변경 ${stats.signatureChanges} · 불통경보 ${stats.unreachableAlarms})"
        )
      }
      .option("checkpointLocation", config.checkpointDir)
      .trigger(Trigger.ProcessingTime(config.triggerInterval))
      .start()

    try query.awaitTermination()
    finally broadcaster.release()
  }
}
