package spark.detectmodel.detect.job

import org.apache.spark.sql.{DataFrame, SparkSession}
import org.apache.spark.sql.functions.{col, concat_ws, get_json_object, udf}
import org.apache.spark.sql.streaming.Trigger

import spark.detectmodel.detect.MinimalMatcher
import spark.detectmodel.detect.alarm.AlarmSink
import spark.detectmodel.detect.loader.{JdbcRuleRowSource, RefreshResult, RuleLoader}
import spark.detectmodel.detect.model.RuleSet
import spark.detectmodel.detect.runtime.{KafkaIO, RuleBroadcaster, SparkSessions}

/**
 * 규칙은 일정 시간마다가 아니라 **매 마이크로배치마다** 다시 로드한다.
 * 그래야 규칙을 고친 뒤 다음 배치(몇 초 뒤)부터 바로 반영된다 — 재시작을 기다리지 않아도 된다.
 * 다만 브로드캐스트(executor로 규칙을 내려보내는 일)는 **서명이 바뀌었을 때만** 한다.
 * 여기서 서명이란, DB 규칙 행을 다 읽어 id순으로 정리해서 만든 SHA-256 해시다.
 */
object DetectJob {
  type AlertWrite = (DataFrame, Long) => Unit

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

    // executor에서 도는 UDF — 브로드캐스트된 규칙셋만 본다(DB 접속 없음, 직렬화 가능한 값만)
    val detect =
      udf((eventJson: String) => MinimalMatcher.evaluateAndDraft(broadcastRules.value, eventJson).orNull)
        .asNondeterministic()

    // 이벤트 원문에서 알림 한 건만 뽑아내는 변환 — null(안 걸림 · 못 읽음)은 버린다
    val alerts = batch
      .select(col("json"))                                   // Kafka 메시지 값(이벤트 JSON 문자열)
      .where(col("json").isNotNull)                          // 값이 빈 메시지는 대조할 것이 없다
      .select(detect(col("json")).as("alert"))               // 규칙에 대어 보고 알림 JSON을 만든다(executor에서 병렬로)
      .where(col("alert").isNotNull)                         // 걸린 규칙이 없는 이벤트는 여기서 사라진다
      .select(
        // 메시지 키 = 대표 규칙 번호 + 그 그룹 키 값(`02-2_Topics.md`).
        // 대표 규칙 확정은 G-06b라 지금은 첫 번째 걸린 규칙이다.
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

  /** 실행 진입점 — 설정 읽기 → 세션 만들기 → 규칙 한 번 읽기 → 스트리밍 시작 → 끝날 때까지 대기. */
  def main(args: Array[String]): Unit = {
    val config = DetectConfig.fromEnv()   // 환경변수(없으면 기본값)로 설정을 모은다

    val spark = SparkSessions.create(config)   // 플랫폼 우회 설정까지 여기서 처리된다

    spark.sparkContext.setLogLevel(config.logLevel)   // Spark 자체 로그 소음을 설정대로 조절
    println(config.describe)                          // 어떤 설정으로 도는지 시작할 때 한 번 찍는다

    val loader = new RuleLoader(new JdbcRuleRowSource(config.db), AlarmSink.OperationLog)   // 운영용: DB에서 읽고, 경보는 운영 기록(로그)으로
    val broadcaster = new RuleBroadcaster(spark)

    // 시작 전에 규칙을 한 번 얻는다. 콜드 스타트면 여기서 닿을 때까지 재시도한다.
    // (여기서 미리 읽어 두면 스트리밍 첫 배치가 규칙 없이 시작하는 일이 없다)
    val first = loader.awaitRules(config.ruleWaitMillis)
    println(s"규칙 ${first.size}개를 읽었다 — 서명 ${first.signature}")
    println(s"  규칙 번호: ${first.ruleIds.mkString(", ")}")
    // 건수 규칙은 대조에 쓰지 않고 모아 두기만 한다 — "몇 개가 어디로 갔는지"를 시작 로그에서 바로 보이게 한다
    if (first.hasThresholds)
      println(s"  건수(threshold) 규칙 ${first.thresholdCount}개는 G-25a 가 맡는다 — 번호: ${first.thresholdIds.mkString(", ")}")
    // 형식이 틀려 뺀 행이 있으면 조용히 넘어가지 않고 이유까지 알려 준다(사용자가 DB를 고칠 수 있게)
    if (first.rejected.nonEmpty) {
      val details = first.rejected
        .map(rejected => rejected.id + "(" + rejected.reasons.mkString("; ") + ")")
        .mkString(", ")
      println(s"  형식이 틀려 뺀 행 ${first.rejected.size}개: $details")
    }
    // 대조할 simple 규칙이 하나도 없으면 이 상태는 "탐지가 살아 있지 않다"는 뜻이다 — 삼키지 않고 알린다
    if (first.isEmpty)
      AlarmSink.logger.warn(s"[start] ${DetectJob.emptyRuleReason(first)}")

    val source = KafkaIO.source(spark, config)   // 이벤트가 들어오는 Kafka 소스

    val write = kafkaWriter(config.kafkaBootstrap, config.alertTopic)   // 알림을 내보낼 곳

    val query = source.writeStream
      .foreachBatch { (batch: DataFrame, batchId: Long) =>
        val outcome =
          try processBatch(spark, loader, broadcaster, batch, batchId, config.ruleWaitMillis, write)
          catch {
            case e: Throwable =>
              // 배치를 실패시켜 오프셋을 넘기지 않는다(다시 읽어 처리한다)
              // — 여기서 삼키면 이번 배치의 이벤트가 영영 사라진다(무손실 위반)
              println(s"[batch $batchId] 실패 — ${e.getMessage}")
              throw e
          }
        val stats = loader.stats
        // 규칙이 바뀐 배치에서만 형식 틀린 행을 알린다 — 매 배치 찍으면 같은 줄이 몇 초마다 쌓여 로그가 넘친다
        // (서명은 형식 틀린 행까지 포함해 만들므로, 그 행을 고치면 바뀜=true 가 되어 정확히 이 순간이 잡힌다)
        if (outcome.rulesChanged && outcome.ruleSet.rejected.nonEmpty) {
          val details = outcome.ruleSet.rejected
            .map(rejected => rejected.id + ": " + rejected.reasons.mkString("; "))
            .mkString(" / ")
          AlarmSink.logger.warn(
            s"[batch $batchId] 형식이 틀려 뺀 규칙 행 ${outcome.ruleSet.rejected.size}개 — $details"
          )
        }
        // 대조할 simple 규칙이 0개면 이 배치는 알림을 낼 수 없다 — threshold 행만 있는 경우와 구분해 알린다
        if (outcome.ruleSet.isEmpty)
          AlarmSink.logger.warn(s"[batch $batchId] ${DetectJob.emptyRuleReason(outcome.ruleSet)}")
        println(
          s"[batch $batchId] 규칙 ${outcome.ruleSet.size}개 · 서명 ${outcome.ruleSet.signature.take(12)}… · " +
            s"바뀜=${outcome.rulesChanged} · 재배포=${outcome.redeployed} · 출처=${outcome.ruleSet.source} · " +
            s"(재읽기 ${stats.reloads} · 서명변경 ${stats.signatureChanges} · 불통경보 ${stats.unreachableAlarms})"
        )
      }
      .option("checkpointLocation", config.checkpointDir)                    // 어디까지 읽었는지(오프셋)를 남겨 재시작해도 이어 읽는다
      .trigger(Trigger.ProcessingTime(config.triggerInterval))               // 설정한 주기마다 마이크로배치 한 번
      .start()

    try query.awaitTermination()   // 스트리밍이 끝날 때까지(오류 · 중지) 여기서 기다린다
    finally broadcaster.release()  // 끝나면 브로드캐스트를 정리해 드라이버 메모리를 돌려준다
  }

  /**
   * "대조할 simple 규칙이 0개"인 이유를 한 줄로 만든다.
   *
   * 같은 0개라도 ① threshold 행만 있는 경우(G-25a를 기다리는 중 — 정상일 수 있다)와
   * ② 읽은 행이 전부 형식 오류이거나 ③ 테이블이 빈 경우(복원 · 시드 실패를 의심해야 한다)는 대응이 다르다.
   * 그래서 로그가 "규칙 0개"라고만 적지 않고 어느 쪽인지까지 적는다.
   */
  private[detect] def emptyRuleReason(ruleSet: RuleSet): String =
    if (ruleSet.hasThresholds)
      s"대조할 simple 규칙이 0개다 — threshold 규칙 ${ruleSet.thresholdCount}개만 있다(세는 기능은 G-25a). 이 배치는 알림을 낼 수 없다."
    else if (ruleSet.rejected.nonEmpty)
      s"대조할 simple 규칙이 0개다 — 읽은 행 ${ruleSet.rejected.size}개가 모두 형식 오류다(detect_rules 를 고쳐야 한다)."
    else
      "대조할 simple 규칙이 0개다 — detect_rules 가 비었다(G-10 복원 · 초기 데이터 상태를 확인해야 한다)."
}
