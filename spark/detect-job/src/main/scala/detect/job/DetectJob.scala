package detect.job
import detect.alarm.AlarmSink
import detect.config.DetectConfig
import detect.loader.{JdbcRuleRowSource, RefreshResult, RuleLoader}
import detect.matcher.MinimalMatcher
import detect.model.RuleSet
import detect.rule.RuleHashing
import detect.runtime.{KafkaIO, RuleBroadcaster, SparkSessions}
import org.apache.spark.sql.DataFrame
import org.apache.spark.sql.functions.{col, lit, struct, to_json, udf}
import org.apache.spark.sql.streaming.Trigger

/**
 * 규칙은 일정 시간마다가 아니라 **매 마이크로배치마다** 다시 로드한다.
 * 다만 브로드캐스트(executor로 규칙을 내려보내는 일)는 **서명이 바뀌었을 때만** 한다.
 * 여기서 서명이란, DB 규칙 행을 다 읽어 id순으로 정리해서 만든 SHA-256 해시다.
 */
object DetectJob {
  /** 데이터 형태 지정 */
  type AlertWrite = (DataFrame, Long) => Unit
  type DlqWrite = (DataFrame, Long) => Unit

  val DlqStage: String      = "detect"
  val RuleErrorCode: String = "RULE_ERROR"

  def kafkaWriter(bootstrap: String, topic: String): AlertWrite =
    (alerts : DataFrame, _: Long) => KafkaIO.write(alerts, bootstrap, topic)

  def processBatch(
    loader: RuleLoader,
    broadcaster : RuleBroadcaster,
    batch :DataFrame,
    batchId: Long,
    ruleWaitMillis: Long,
    write: AlertWrite,
    writeDlq: DlqWrite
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

    // 탐지 결과의 detected_at — 드라이버가 배치마다 한 번 정해 UDF에 넘긴다(UDF 안에서 현재 시각을 읽지 않는다)
    val detectedAtMillis = System.currentTimeMillis()

    // executor에서 도는 평가 UDF — 브로드캐스트된 규칙셋만 본다(DB 접속 없음, 직렬화 가능한 값만).
    // 함수는 순수하지만 asNondeterministic으로 표시한다: 아래에서 결과 칸을 두 번(알림 · DLQ) 꺼내 쓰는데,
    // 최적화기가 UDF를 칸마다 복제해 같은 이벤트를 두 번 대조하지 않게 막으려는 것이다.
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
        .where(col("out.alert").isNotNull)                   // 걸린 규칙이 없는 이벤트는 알림이 없다
        .select(
          // 키: `대표 규칙 번호|그룹 값` — UDF가 이벤트를 대조하면서 만들어 둔 값(MinimalMatcher.alertKey)
          col("out.alertKey").as("key"),
          col("out.alert").as("value")
        )

      // 평가 오류 → 정규화 후 DLQ. 값은 stage · reason · original 세 칸뿐이고 original은 받은 이벤트 문자열 그대로,
      // 키는 로그 소스 값이다(02-2 「처리 실패 메시지 — DLQ」 · ADR-145). 사유의 자세한 글은 DLQ에 싣지 않는다(칸이 셋뿐).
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

    val source = KafkaIO.source(spark, config)
    val write = kafkaWriter(config.kafkaBootstrap, config.alertTopic)
    val writeDlq: DlqWrite = kafkaWriter(config.kafkaBootstrap, config.dlqTopic)

    val query = source.writeStream
      .foreachBatch { (batch: DataFrame, batchId: Long) =>
        val outcome =
          try processBatch(loader, broadcaster, batch, batchId, config.ruleWaitMillis, write, writeDlq)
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

    try query.awaitTermination()
    finally broadcaster.release()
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
