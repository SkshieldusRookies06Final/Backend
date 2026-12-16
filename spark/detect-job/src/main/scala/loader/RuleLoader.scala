package spark.detectmodel.detect.loader

import java.sql.SQLException
import java.util.concurrent.atomic.AtomicLong

import scala.util.control.NonFatal

import spark.detectmodel.detect.alarm.AlarmSink
import spark.detectmodel.detect.model.RuleSet

/**
 * `RuleLoader.refresh()`의 결과 — 매 마이크로배치마다 부른다.
 *
 * "읽었다 / 못 읽었지만 직전 것으로 계속한다 / 아직 아무 규칙도 없다" 세 가지만 있으면 되고,
 * 부르는 쪽(DetectJob)은 이 세 갈래로만 갈라진다.
 */
sealed trait RefreshResult

object RefreshResult {
  final case class Loaded(ruleSet: RuleSet, changed: Boolean) extends RefreshResult
  final case class KeptLastKnownGood(ruleSet: RuleSet, error: Throwable) extends RefreshResult
  final case class ColdStart(error: Throwable) extends RefreshResult
}

/** 로더가 지금까지 한 일의 숫자 요약 — 로그 · 테스트에서 "얼마나 자주 다시 읽고, 바뀌고, 끊겼나"를 본다. */
final case class LoaderStats(reloads: Long, signatureChanges: Long, unreachableAlarms: Long)
// reloads            = 규칙을 다시 읽은 횟수(배치 수와 거의 같다)
// signatureChanges   = 서명이 바뀐 횟수(규칙이 실제로 바뀐 횟수)
// unreachableAlarms  = 규칙 DB 불통 경보를 낸 횟수(불통 구간마다 1회)

/**
 * 규칙 로더 — **드라이버에서만** 산다.
 *
 * - 매 마이크로배치(`foreachBatch`)마다 `refresh()`로 테이블을 다시 읽는다.
 * - 서명이 바뀌었을 때만 다시 배포(브로드캐스트)한다.
 * - DB에 닿지 못하면 직전에 읽은 규칙셋(last-known-good)으로 계속하고 경보를 낸다.
 * - 콜드 스타트(직전 규칙 없음)면 경보를 내고, `awaitRules`가 닿을 때까지 재시도한다.
 *
 * 정리: 규칙이 잠깐 안 읽힌다고 탐지를 멈추면 그 사이 이벤트를 놓친다. 그래서 "불통은 계속,
 * 규칙이 아예 없을 때만 기다림"이 이 클래스의 기본 자세다.
 */
final class RuleLoader(val rowSource: RuleRowSource, val alarms: AlarmSink = AlarmSink.OperationLog) {   // rowSource: 규칙을 어디서 읽을지 / alarms: 경보를 어디로 낼지(기본은 운영 기록)

  @volatile private var active: Option[RuleSet]        = None    // 지금 쓰고 있는 규칙셋 — 불통일 때 여기 있는 것으로 계속한다
  @volatile private var lastSignature: Option[String]  = None    // 직전에 읽은 서명 — 이번 서명과 비교해 "바뀌었나"를 판단
  @volatile private var inOutage: Boolean              = false   // 지금 불통 구간 안인지(경보를 구간마다 한 번만 내려고)

  // 통계는 여러 스레드가 함께 읽을 수 있어 원자값으로 센다(세는 동안 값이 어긋나지 않게)
  private val reloadCount          = new AtomicLong(0L)
  private val signatureChangeCount = new AtomicLong(0L)
  private val unreachableCount     = new AtomicLong(0L)

  /** 지금 들고 있는 규칙셋(아직 한 번도 못 읽었으면 None). */
  def current: Option[RuleSet] = active

  /** 지금까지의 통계 한 묶음 — 로그에 찍어 "규칙이 자주 바뀌는지 · DB가 자주 끊기는지"를 본다. */
  def stats: LoaderStats =
    LoaderStats(reloadCount.get(), signatureChangeCount.get(), unreachableCount.get())

  /**
   * 매 배치 부른다. 예외를 밖으로 던지지 않는다 —
   * 불통은 "직전 규칙으로 계속"이 정해진 동작이라 배치를 실패시키지 않는다.
   */
  def refresh(): RefreshResult = {
    reloadCount.incrementAndGet()
    try {
      val rows   = rowSource.readRows()                                        // DB(또는 테스트용 메모리)에서 행 전체를 읽는다
      val fresh  = RuleSet.fromRows(rows, RuleSet.Source.Database)             // 검증해 규칙셋으로 만든다
      val changed = !lastSignature.contains(fresh.signature)                   // 처음 읽었거나 서명이 다르면 "바뀌었다"

      // 불통이었다가 다시 닿은 경우 — 복구 사실을 로그에 한 번 남긴다(경보만 있고 복구 기록이 없으면 오해한다)
      if (inOutage) {
        inOutage = false
        AlarmSink.logger.warn(s"규칙 DB에 다시 닿았다 — 서명 ${fresh.signature}")
      }
      lastSignature = Some(fresh.signature)
      active = Some(fresh)                                                     // 성공한 규칙셋은 곧바로 "직전 것"이 된다
      if (changed) signatureChangeCount.incrementAndGet()
      RefreshResult.Loaded(fresh, changed)
    } catch {
      // 불통은 예외를 밖으로 던지지 않는다 — 배치를 실패시키면 스트리밍이 멈추거나 같은 이벤트를 계속 다시 읽는다
      case NonFatal(error) =>
        if (!inOutage) {
          // 불통 구간마다 한 번만 경보한다(배치가 몇 초마다 도므로 그대로 두면 로그가 넘친다)
          inOutage = true
          unreachableCount.incrementAndGet()
          alarms.alarm(
            RuleLoader.UnreachableAlarm,
            s"규칙 DB에 닿지 못했다(${rowSource.describe}): ${RuleLoader.describeCause(error)}"
          )
        }
        active match {
          // 직전 규칙이 있으면 그것으로 계속 — 출처만 LastKnownGood으로 바꿔 "지금 것은 DB 최신이 아니다"를 표시한다
          case Some(last) =>
            RefreshResult.KeptLastKnownGood(last.copy(source = RuleSet.Source.LastKnownGood), error)
          // 직전 규칙조차 없으면 대조할 방법이 없다 — 부르는 쪽이 기다리든 실패하든 정하게 넘긴다
          case None =>
            RefreshResult.ColdStart(error)
        }
    }
  }

  /**
   * 콜드 스타트에서 규칙을 얻을 때까지 재시도한다(정해진 동작 — 「닿을 때까지 재시도」).
   *
   * `timeoutMillis`가 지나도 규칙이 없으면 예외를 던진다. 조용히 배치를 건너뛰면
   * 그 사이 이벤트가 오프셋만 넘어가 사라지기 때문이다(무손실 위반).
   * `intervalMillis`는 재시도 사이 쉬는 시간 — 1초면 DB가 금방 돌아왔을 때 빨리 붙고, DB를 너무 자주 두드리지도 않는다.
   */
  def awaitRules(timeoutMillis: Long, intervalMillis: Long = 1000L): RuleSet = {
    val deadline = System.currentTimeMillis() + timeoutMillis
    var result: Option[RuleSet] = None
    while (result.isEmpty) {
      refresh() match {
        case RefreshResult.Loaded(ruleSet, _)            => result = Some(ruleSet)   // 읽었으면 끝
        case RefreshResult.KeptLastKnownGood(ruleSet, _) => result = Some(ruleSet)   // 직전 것이 있으면 그것으로 출발
        case RefreshResult.ColdStart(_) =>
          // 한도까지 기다려도 규칙이 없으면 멈춘다 — 규칙 없이 돌면 모든 이벤트를 그냥 흘려보내게 된다
          if (System.currentTimeMillis() >= deadline)
            throw new IllegalStateException(
              s"규칙 DB에 닿지 못해 규칙을 얻지 못했다(${rowSource.describe}) — ${timeoutMillis}ms 동안 재시도했다. " +
                "콜드 스타트에서는 규칙 없이 이벤트를 대조할 수 없다(이벤트를 버리지 않는다)."
            )
          Thread.sleep(intervalMillis)   // 잠깐 쉬었다가 다시 시도(쉬지 않으면 DB와 이 프로세스가 서로를 계속 두드린다)
      }
    }
    result.get
  }
}

object RuleLoader {
  /** 규칙 DB 불통 경보 이름(G-06 명세 「정해진 값」). */
  val UnreachableAlarm: String = "detect_rules_db_unreachable"

  /**
   * 경보 문구에 실을 원인 요약 — 예외 종류를 늘 적고, SQL 예외면 `SQLState`까지 붙인다.
   *
   * `refresh`는 예외 종류를 안 가리고 모두 "불통"으로 보기 때문에, 이 한 줄이 없으면
   * 접속이 안 되는 것(`08…` · 타임아웃)과 스키마 · 권한이 틀린 것(`42…` · `42501`)이 로그에서 구분되지 않는다.
   * 스키마 · 권한 오류는 스스로 낮지 않으므로(사람이 고쳐야 낫는다), 이 구분이 있어야 사람이 바로 판단할 수 있다.
   */
  def describeCause(error: Throwable): String = {
    val base = s"${error.getClass.getSimpleName}: ${error.getMessage}"   // 어떤 예외인지 + 원문 메시지
    error match {
      case sql: SQLException =>
        val state = Option(sql.getSQLState).getOrElse("-")                // 드라이버가 상태 코드를 안 줄 때도 칸은 남긴다
        s"$base (SQLState=$state${sqlStateHint(state)})"
      case _ => base                                                       // SQL 밖의 오류(직렬화 · NPE 등)는 그대로
    }
  }

  /** `SQLState` 앞 두 자리로 원인 갈래를 짧게 적는다 — 로그를 읽는 사람이 코드 표를 찾지 않아도 되게. */
  def sqlStateHint(state: String): String =
    if (state.startsWith("08")) " — 접속 · 타임아웃(SQLState 08)"
    else if (state == "42501") " — 권한 없음"
    else if (state.startsWith("42")) " — 스키마 · SQL 오류(테이블 · 칼럼 이름 · 타입)"
    else ""
}
