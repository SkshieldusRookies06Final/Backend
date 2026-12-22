package detect.job
import detect.alarm.AlarmSink
import detect.config.DetectConfig
import detect.loader.{JdbcRuleRowSource, RuleLoader, RuleRefresher}
import detect.matcher.MinimalMatcher
import detect.model.RuleSet
import detect.rule.RuleHashing
import detect.runtime.{KafkaIO, RuleBroadcaster, RuleCommands, SparkSessions}
import org.apache.spark.sql.DataFrame
import org.apache.spark.sql.functions.{col, lit, struct, to_json, udf}
import org.apache.spark.sql.streaming.Trigger

/** 규칙을 < 시작, `rules_changed`에서 신호가 왔을 때 > driver가 다시 읽는다.
 * 배치는 current만을 확인하며 서명이 다를 시, 브로드캐스트가 일어난다.
 */
object DetectJob {
  /**  배치 결과를 내보내는 함수의 모양 — 운영 : Kafka(kafkaWriter)*/
  type AlertWrite = (DataFrame, Long) => Unit
  type DlqWrite = (DataFrame, Long) => Unit

  val DlqStage: String      = "detect"
  val RuleErrorCode: String = "RULE_ERROR"

  def kafkaWriter(bootstrap: String, topic: String): AlertWrite =
    (alerts : DataFrame, _: Long) => KafkaIO.write(alerts, bootstrap, topic)

  def processBatch(
    rules: RuleRefresher,
    broadcaster : RuleBroadcaster,
    batch :DataFrame,
    batchId: Long,
    write: AlertWrite,
    writeDlq: DlqWrite
  ): BatchOutcome = {
    val ruleSet = rules.current.getOrElse(
      throw new IllegalStateException("규칙을 아직 한 번도 읽지 못했다")
    )

    val (broadcastRules, redeployed) = broadcaster.acquire(ruleSet)
    val detectedAtMillis = System.currentTimeMillis()

    // executor에서 도는 평가 UDF 생성
    val detect =
      udf((eventJson: String, atMillis: Long) => MinimalMatcher.detect(broadcastRules.value, eventJson, atMillis))
        .asNondeterministic()

    val evaluated = batch
      .select(col("json"))                                   // Kafka 메시지 값(이벤트 JSON 문자열)
      .where(col("json").isNotNull)                          // 값이 빈 메시지는 대조할 것이 없다
      .select(col("json"), detect(col("json"), lit(detectedAtMillis)).as("out"))  // 규칙에 대어 본다(executor에서 병렬로)
      .persist()                                             // 알림 · DLQ 두 번 쓰는 동안 Kafka를 다시 읽거나 다시 대조하지 않게

    try {
      val alerts = evaluated
        .where(col("out.alert").isNotNull)
        .select(
          // 키: `대표 규칙 번호|그룹 값` — UDF가 이벤트를 대조하면서 만들어 둔 값(MinimalMatcher.alertKey)
          col("out.alertKey").as("key"),
          col("out.alert").as("value")
        )

      val ruleErrors = evaluated
        .where(col("out.ruleError").isNotNull)
        .select(
          col("out.sourceType").as("key"),   // UDF가 이미 읽은 source_type — 원본 이벤트를 다시 파싱하지 않는다
          to_json(struct(lit(DlqStage).as("stage"), lit(RuleErrorCode).as("reason"), col("json").as("original"))).as("value")
        )

      write(alerts, batchId)
      writeDlq(ruleErrors, batchId)
    } finally evaluated.unpersist()

    BatchOutcome(
      batchId = batchId,
      ruleSet = ruleSet,
      rulesChanged = redeployed,
      redeployed = redeployed,
      keptLastKnownGood = rules.keptLastKnownGood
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
    println(s"규칙 ${set.size}개를 읽었다 — 서명 ${set.signature}${DetectJob.lastUpdatedText(set)}")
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

    // 규칙 변경 신호로만 다시 읽는다 — 읽는 일은 백그라운드 스레드가 하고 배치는 기다리지 않는다
    val refresher = new RuleRefresher(loader)
    refresher.start()

    // 규칙 변경 토픽 — rules_changed 신호가 오면 다음 tick에 다시 읽게 한다.
    // 신호 말고는 다시 읽을 길이 없으므로 이 질의가 죽으면 작업 전체를 멈춘다(아래 awaitAnyTermination) — 다시 뜨면 시작할 때 규칙을 읽는다
    val commandQuery = KafkaIO.commandSource(spark, config).writeStream
      .foreachBatch { (commands: DataFrame, batchId: Long) =>
        val signals = commands.collect().count(row => RuleCommands.isRulesChanged(row.getString(0)))
        if (signals > 0) {
          println(s"[command $batchId] 규칙 변경 신호 ${signals}건 — 규칙을 다시 읽는다")
          refresher.request()
        }
      }
      .option("checkpointLocation", s"${config.checkpointDir}-command")
      .trigger(Trigger.ProcessingTime("1 second"))
      .start()

    val source = KafkaIO.source(spark, config)
    val write = kafkaWriter(config.kafkaBootstrap, config.alertTopic)
    val writeDlq: DlqWrite = kafkaWriter(config.kafkaBootstrap, config.dlqTopic)

    val query = source.writeStream
      .foreachBatch { (batch: DataFrame, batchId: Long) =>
        val outcome =
          try processBatch(refresher, broadcaster, batch, batchId, write, writeDlq)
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
            s"(재읽기 ${stats.reloads} · 서명변경 ${stats.signatureChanges} · 불통경보 ${stats.unreachableAlarms})" +
            (if (outcome.rulesChanged) DetectJob.lastUpdatedText(outcome.ruleSet) else "")
        )
      }

      .option("checkpointLocation", config.checkpointDir)
      .trigger(Trigger.ProcessingTime(config.triggerInterval))
      .start()

    // 탐지 질의든 명령 질의든 하나라도 끝나면 멈춘다 — 명령 질의만 죽은 채 옛 규칙으로 조용히 탐지하지 않게
    try spark.streams.awaitAnyTermination()
    finally {
      refresher.stop()
      commandQuery.stop()
      broadcaster.release()
    }
  }

  /** 규칙셋이 바뀐 배치의 로그에 붙이는 한 마디 — 가장 최근에 고친 규칙과 그 시각. `updated_at`이 없으면 빈 문자열. */
  private[detect] def lastUpdatedText(ruleSet: RuleSet): String =
    ruleSet.lastUpdated.fold("") { case (id, at) => s" · 최근 수정 $id (${RuleHashing.formatInstant(at)})" }

  private[detect] def emptyRuleReason(ruleSet: RuleSet): String =
    if (ruleSet.hasThresholds)
      s"대조할 simple 규칙이 0개다 — threshold 규칙 ${ruleSet.thresholdCount}개만 있다(세는 기능은 G-25a). 이 배치는 알림을 낼 수 없다."
    else if (ruleSet.rejected.nonEmpty)
      s"대조할 simple 규칙이 0개다 — 읽은 행 ${ruleSet.rejected.size}개가 모두 형식 오류다(detect_rules 를 고쳐야 한다)."
    else
      "대조할 simple 규칙이 0개다 — detect_rules 가 비었다(G-10 복원 · 초기 데이터 상태를 확인해야 한다)."
}
