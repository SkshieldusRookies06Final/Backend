package detect.job
import detect.alarm.AlarmSink
import detect.config.DetectConfig
import detect.loader.{JdbcRuleRowSource, RefreshResult, RuleLoader}
import detect.matcher.MinimalMatcher
import detect.model.RuleSet
import detect.runtime.{KafkaIO, RuleBroadcaster, SparkSessions}
import org.apache.spark.sql.DataFrame
import org.apache.spark.sql.functions.{col, concat_ws, get_json_object, udf}
import org.apache.spark.sql.streaming.Trigger
/**
 * 규칙은 일정 시간마다가 아니라 **매 마이크로배치마다** 다시 로드한다.
 * 다만 브로드캐스트(executor로 규칙을 내려보내는 일)는 **서명이 바뀌었을 때만** 한다.
 * 여기서 서명이란, DB 규칙 행을 다 읽어 id순으로 정리해서 만든 SHA-256 해시다.
 */
object DetectJob {
  type AlertWrite = (DataFrame, Long) => Unit

  def kafkaWriter(bootstrap: String, topic: String): AlertWrite =
    (alerts : DataFrame, _: Long) => KafkaIO.write(alerts, bootstrap, topic)

  def processBatch(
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

    // executor에서 도는 UDF — 브로드캐스트된 규칙셋만 본다(DB 접속 없음, 직렬화 가능한 값만)
    val detect =
      udf((eventJson: String) => MinimalMatcher.evaluateAndDraft(broadcastRules.value, eventJson).orNull)
        .asNondeterministic()

    val alerts = batch
      .select(col("json"))                                   // Kafka 메시지 값(이벤트 JSON 문자열)
      .where(col("json").isNotNull)                          // 값이 빈 메시지는 대조할 것이 없다
      .select(detect(col("json")).as("alert"))               // 규칙에 대어 보고 알림 JSON을 만든다(executor에서 병렬로)
      .where(col("alert").isNotNull)                         // 걸린 규칙이 없는 이벤트는 여기서 사라진다
      .select(
        // 키를 이렇게 두는 이유: 같은 규칙 · 같은 그룹의 알림이 같은 파티션으로 가서 순서가 유지되게 하려는 것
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

  def main(args: Array[String]): Unit = {
    val config = DetectConfig.fromEnv()
    val spark = SparkSessions.create(config)

    spark.sparkContext.setLogLevel(config.logLevel)
    println(config.describe)

    val loader = new RuleLoader(new JdbcRuleRowSource(config.db), AlarmSink.OperationLog)
    val broadcaster = new RuleBroadcaster(spark)

    val set = loader.awaitRules(config.ruleWaitMillis)
    println(s"규칙 ${set.size}개를 읽었다 — 서명 ${set.signature}")
    println(s"  규칙 번호: ${set.ruleIds.mkString(", ")}")
    if (set.hasThresholds)
      println(s"  건수(threshold) 규칙 ${set.thresholdCount}개는 G-25a 가 맡는다 — 번호: ${set.thresholdIds.mkString(", ")}")

    if (set.rejected.nonEmpty) {
      val details = set.rejected
        .map(rejected => rejected.id + "(" + rejected.reasons.mkString("; ") + ")")
        .mkString(", ")
      println(s"  형식이 틀려 뺀 행 ${set.rejected.size}개: $details")
    }
    if (set.isEmpty)
      AlarmSink.logger.warn(s"[start] ${DetectJob.emptyRuleReason(set)}")

    val source = KafkaIO.source(spark, config)
    val write = kafkaWriter(config.kafkaBootstrap, config.alertTopic)

    val query = source.writeStream
      .foreachBatch { (batch: DataFrame, batchId: Long) =>
        val outcome =
          try processBatch(loader, broadcaster, batch, batchId, config.ruleWaitMillis, write)
          catch {
            case e: Throwable =>
              println(s"[batch $batchId] 실패 — ${e.getMessage}")
              throw e
          }

        val stats = loader.stats

        if (outcome.rulesChanged && outcome.ruleSet.rejected.nonEmpty) {
          val details = outcome.ruleSet.rejected
            .map(rejected => rejected.id + ": " + rejected.reasons.mkString("; "))
            .mkString(" / ")
          AlarmSink.logger.warn(
            s"[batch $batchId] 형식이 틀려 뺀 규칙 행 ${outcome.ruleSet.rejected.size}개 — $details"
          )
        }

        if (outcome.ruleSet.isEmpty)
          AlarmSink.logger.warn(s"[batch $batchId] ${DetectJob.emptyRuleReason(outcome.ruleSet)}")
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

  private[detect] def emptyRuleReason(ruleSet: RuleSet): String =
    if (ruleSet.hasThresholds)
      s"대조할 simple 규칙이 0개다 — threshold 규칙 ${ruleSet.thresholdCount}개만 있다(세는 기능은 G-25a). 이 배치는 알림을 낼 수 없다."
    else if (ruleSet.rejected.nonEmpty)
      s"대조할 simple 규칙이 0개다 — 읽은 행 ${ruleSet.rejected.size}개가 모두 형식 오류다(detect_rules 를 고쳐야 한다)."
    else
      "대조할 simple 규칙이 0개다 — detect_rules 가 비었다(G-10 복원 · 초기 데이터 상태를 확인해야 한다)."
}
