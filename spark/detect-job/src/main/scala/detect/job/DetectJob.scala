package detect.job
import detect.alarm.OpsAlarmSink
import detect.config.DetectConfig
import detect.loader.{JdbcRuleRowSource, RuleLoader, RuleRefresher}
import detect.matcher.MinimalMatcher
import detect.model.RuleSet
import detect.rule.RuleHashing
import detect.runtime.{KafkaIO, RuleBroadcaster, RulesChangedWatcher, SparkSessions}
import org.apache.spark.sql.DataFrame
import org.apache.spark.sql.functions._
import org.apache.spark.sql.streaming.Trigger

import java.time.Instant

/** 규칙을 [시작, `rules_changed`에서 신호가 왔을 때] driver가 다시 읽는다.
 * 배치는 current만을 확인하며 서명이 다를 시, 브로드캐스트가 일어난다. */
object DetectJob {
  /**  배치 결과를 내보내는 함수의 모양 — 운영 : Kafka(kafkaWriter) */
  type AlertWrite = (DataFrame, Long) => Unit
  type DlqWrite = (DataFrame, Long) => Unit

  // kafka.dlq용 오류 영역, 오류 이유
  val DlqStage: String      = "detect"
  val RuleErrorCode: String = "RULE_ERROR"

  // 브로커와 토픽을 지정하고 AlertWrite를 만들어 KafkaIO.write를 사용할 수 있게하는 함수
  def kafkaWriter(bootstrap: String, topic: String): AlertWrite =
    (alerts: DataFrame, _: Long) => KafkaIO.write(alerts, bootstrap, topic)

  // 배치마다 진행되는 전체 틀
  def processBatch(
    rules: RuleRefresher,
    broadcaster : RuleBroadcaster,
    batch :DataFrame,
    batchId: Long,
    write: AlertWrite,
    writeDlq: DlqWrite
  ): BatchOutcome = {
    // 마지막으로 읽은 규칙셋 — 한 번도 못 읽었으면(None) 오류
    val ruleSet = rules.current.getOrElse(
      throw new IllegalStateException("규칙을 아직 한 번도 읽지 못했다")
    )

    val (broadcastRules, redeployed) = broadcaster.acquire(ruleSet)

    val detect =
      udf((eventJson: String) => MinimalMatcher.detect(broadcastRules.value, eventJson))
        .asNondeterministic()

    // detected_at은 알림 토픽에 쓰기 직전의 시각이다 — persist한 평가 결과에 넣지 않고, 쓰면서 한 건씩 붙인다
    val stampDetectedAt =
      udf((alert: String) => MinimalMatcher.withDetectedAt(alert, Instant.ofEpochMilli(System.currentTimeMillis())))
        .asNondeterministic()

    val evaluated = batch
      .select(col("json"))
      .where(col("json").isNotNull)
      .select(col("json"), detect(col("json")).as("out"))
      .persist()

    try {
      val alerts = evaluated
        .where(col("out.alert").isNotNull)
        .select(
          // 키: `대표 규칙 번호|그룹 값` — UDF가 이벤트를 대조하면서 만들어 둔 값(MinimalMatcher.alertKey)
          col("out.alertKey").as("key"),
          stampDetectedAt(col("out.alert")).as("value")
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
    // 기본 세팅 부분 ( DetectModel 기본 설정, SparkSession 설정 )
    val config = DetectConfig.fromEnv()
    val spark = SparkSessions.create(config)

    // Spark 노출 로그 수준 선정
    spark.sparkContext.setLogLevel(config.logLevel)
    println(config.describe)

    // RuleLoader와 그에 맞는 룰 읽는 방법 설정 - BroadCaster 설정
    val loader = new RuleLoader(new JdbcRuleRowSource(config.db), OpsAlarmSink.OperationLog)
    val broadcaster = new RuleBroadcaster(spark)

    // 현재 DB에 올라와있는 룰 처음 읽어오기 시도 ( 이 경우, 못 읽어오면 탐지를 시도할 수 있는 이전 규칙 세트가 없기에 콜드 스타트에 걸린다. )
    val set = loader.awaitRules(config.ruleWaitMillis)
    println(s"규칙 ${set.size}개를 읽었다 — 서명 ${set.signature}${DetectJob.lastUpdatedText(set)}")
    println(s"  규칙 번호: ${set.ruleIds.mkString(", ")}")
    if (set.hasThresholds)
      println(s"  건수(threshold) 규칙 ${set.thresholdCount}개는 G-25a 가 맡는다 — 번호: ${set.thresholdIds.mkString(", ")}")

    // 거절된 규칙이 존재할 경우, 처리 방식
    if (set.rejected.nonEmpty) {
      val details = set.rejected
        .map(rejected => rejected.id + "(" + rejected.reasons.mkString("; ") + ")")
        .mkString(", ")
      OpsAlarmSink.logger.warn(s"[start] 형식이 틀려 뺀 규칙 행 ${set.rejected.size}개 — $details")
    }

    // 규칙셋이 비어있을 경우, 처리 방식
    if (set.isEmpty)
      OpsAlarmSink.logger.warn(s"[start] ${DetectJob.emptyRuleReason(set)}")

    // 규칙 변경 시, 다시 불러올 구조를 세팅
    val refresher = new RuleRefresher(loader)
    refresher.start()

    // 규칙 변경 토픽 — 메시지가 한 건이라도 오면(모양과 상관없이) 다음 tick에 다시 읽게 한다. 약속한 모양이 아니면 운영 경보를 낸다.
    // 신호 말고는 다시 읽을 길이 없으므로 이 질의가 죽으면 작업 전체를 멈춘다(아래 awaitAnyTermination) — 다시 뜨면 시작할 때 규칙을 읽는다
    val rulesChangedWatcher = new RulesChangedWatcher(OpsAlarmSink.OperationLog)
    val rulesChangedQuery = KafkaIO.rulesChangedSource(spark, config).writeStream
      .foreachBatch { (messages: DataFrame, batchId: Long) =>
        val values = messages.collect().map(_.getString(0)).toSeq   // 배치당 건수 · 글자 수 상한이 있다(KafkaIO.rulesChangedSource)
        if (rulesChangedWatcher.receive(batchId, values)) {
          println(s"[rules.changed $batchId] 메시지 ${values.size}건 — 규칙을 다시 읽는다")
          refresher.request()
        }
      }
      .option("checkpointLocation", s"${config.checkpointDir}-command")
      .trigger(Trigger.ProcessingTime("1 second"))
      .start()

    // Kafka가 읽어오는 것, 쓰는 것, dlq에 쓰는 것 설정
    val source = KafkaIO.readSource(spark, config)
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

        // 규칙이 바뀐 배치에만 찍는다(시작 뒤 첫 배치 포함) — 트리거가 0초라 배치마다 찍으면 같은 줄이 쌓여 경보가 묻힌다
        if (outcome.rulesChanged) {
          val rules = outcome.ruleSet
          println(
            s"[batch $batchId] 새 규칙셋으로 대조한다 — 규칙 ${rules.size}개 · 서명 ${rules.signature.take(12)}…" +
              DetectJob.lastUpdatedText(rules)
          )
          if (rules.rejected.nonEmpty) {
            val details = rules.rejected
              .map(rejected => rejected.id + ": " + rejected.reasons.mkString("; "))
              .mkString(" / ")
            OpsAlarmSink.logger.warn(s"[batch $batchId] 형식이 틀려 뺀 규칙 행 ${rules.rejected.size}개 — $details")
          }
          if (rules.isEmpty) OpsAlarmSink.logger.warn(s"[batch $batchId] ${DetectJob.emptyRuleReason(rules)}")
        }
      }

      .option("checkpointLocation", config.checkpointDir)
      .trigger(Trigger.ProcessingTime(config.triggerInterval))
      .start()

    // 탐지 질의든 명령 질의든 하나라도 끝나면 멈춘다 — 명령 질의만 죽은 채 옛 규칙으로 조용히 탐지하지 않게
    try spark.streams.awaitAnyTermination()
    finally {
      refresher.stop()
      rulesChangedQuery.stop()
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
