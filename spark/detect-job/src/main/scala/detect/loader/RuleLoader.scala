package detect.loader
import detect.alarm.AlarmSink
import detect.model.RuleSet
import detect.rule.{RuleHashing, RuleSetBuilder}

import java.sql.SQLException
import java.time.Instant
import java.util.concurrent.atomic.AtomicLong

import scala.util.control.NonFatal


/**
 * `RuleLoader.refresh()`의 결과 — 매 마이크로배치마다 부른다.
 */
sealed trait RefreshResult

object RefreshResult {
  final case class Loaded(ruleSet: RuleSet, changed: Boolean) extends RefreshResult
  final case class KeptLastKnownGood(ruleSet: RuleSet, error: Throwable) extends RefreshResult
  final case class ColdStart(error: Throwable) extends RefreshResult
}

/** 로더가 지금까지 한 일의 숫자 요약 — 로그 · 테스트에서 "얼마나 자주 다시 읽고, 바뀌고, 끊겼나"를 본다. */
final case class LoaderStats(reloads: Long, signatureChanges: Long, unreachableAlarms: Long)


final class RuleLoader(val rowSource: RuleRowSource, val alarms: AlarmSink = AlarmSink.OperationLog) {

  @volatile private var active: Option[RuleSet]        = None    // 지금 쓰고 있는 규칙셋 — 불통일 때 여기 있는 것으로 계속한다
  @volatile private var lastSignature: Option[String]  = None    // 직전에 읽은 서명 — 이번 서명과 비교해 "바뀌었나"를 판단
  @volatile private var inOutage: Boolean              = false   // 지금 불통 구간 안인지(경보를 구간마다 한 번만 내려고)
  @volatile private var lastCause: Option[String]      = None    // 불통 구간에서 마지막으로 본 원인(바뀌면 로그 한 줄)

  // 통계는 여러 스레드가 함께 읽을 수 있어 원자값으로 센다(세는 동안 값이 어긋나지 않게)
  private val reloadCount          = new AtomicLong(0L)
  private val signatureChangeCount = new AtomicLong(0L)
  private val unreachableCount     = new AtomicLong(0L)

  def current: Option[RuleSet] = active

  def stats: LoaderStats =
    LoaderStats(reloadCount.get(), signatureChangeCount.get(), unreachableCount.get())

  def refresh(): RefreshResult = {
    reloadCount.incrementAndGet()
    try {
      val rows      = rowSource.readRows()                                     // DB(또는 테스트용 메모리)에서 행 전체를 읽는다
      val signature = RuleHashing.signatureOf(rows)                            // 파싱하기 전에 서명부터 만든다
      val changed   = !lastSignature.contains(signature)                       // 처음 읽었거나 서명이 다르면 "바뀌었다"

      // 서명이 같으면 행도 같다 — 같은 행을 다시 파싱해도 같은 규칙셋이 나오므로 직전 것을 쓴다(읽은 시각만 새로).
      // 서명이 다르거나 아직 규칙셋이 없을 때만 검증 · 파싱한다.
      val fresh = active match {
        case Some(last) if !changed => last.copy(loadedAt = Instant.now(), source = RuleSet.Source.Database)
        case _                      => RuleSetBuilder.fromRows(rows, RuleSet.Source.Database, Some(signature))
      }

      if (inOutage) {
        inOutage = false
        lastCause = None
        AlarmSink.logger.warn(s"규칙 DB에 다시 닿았다 — 서명 ${fresh.signature}")
      }
      lastSignature = Some(fresh.signature)
      active = Some(fresh)
      if (changed) signatureChangeCount.incrementAndGet()
      RefreshResult.Loaded(fresh, changed)
    } catch {
      case NonFatal(error) =>
        val cause = RuleLoader.causeOf(error)
        if (!inOutage) {
          // 구간 시작 — 경보 한 번 (지금과 같다)
          inOutage = true
          lastCause = Some(cause)
          unreachableCount.incrementAndGet()
          alarms.alarm(
            RuleLoader.UnreachableAlarm,
            s"규칙 DB에 닿지 못했다(${rowSource.describe}): ${RuleLoader.describeCause(error)}"
          )
        } else if (!lastCause.contains(cause)) {
          // 구간 안에서 원인이 바뀌었다 — 경보는 다시 내지 않고 로그만 남긴다
          lastCause = Some(cause)
          AlarmSink.logger.warn(s"규칙 DB 불통 원인이 바뀌었다(${rowSource.describe}): ${RuleLoader.describeCause(error)}")
        }
        active match {
          case Some(last) =>
            RefreshResult.KeptLastKnownGood(last.copy(source = RuleSet.Source.LastKnownGood), error)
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
          if (System.currentTimeMillis() >= deadline)
            throw new IllegalStateException(
              s"규칙 DB에 닿지 못해 규칙을 얻지 못했다(${rowSource.describe}) — ${timeoutMillis}ms 동안 재시도했다. " +
                "콜드 스타트에서는 규칙 없이 이벤트를 대조할 수 없다(이벤트를 버리지 않는다)."
            )
          Thread.sleep(intervalMillis)
      }
    }
    result.get
  }
}

object RuleLoader {
  val UnreachableAlarm: String = "detect_rules_db_unreachable"

  /**
   * 경보 문구에 실을 원인 요약 — 예외 종류를 늘 적고, SQL 예외면 `SQLState`까지 붙인다.
   *
   * `refresh`는 예외 종류를 안 가리고 모두 "불통"으로 보기 때문에, 이 한 줄이 없으면
   * 접속이 안 되는 것(`08…` · 타임아웃)과 스키마 · 권한이 틀린 것(`42…` · `42501`)이 로그에서 구분되지 않는다.
   * 스키마 · 권한 오류는 스스로 낮지 않으므로(사람이 고쳐야 낫는다), 이 구분이 있어야 사람이 바로 판단할 수 있다.
   */
  private[loader] def causeOf(error: Throwable): String = {
    val root = Iterator.iterate(error)(_.getCause).takeWhile(_ != null).take(10).toSeq.last   // 감싼 예외를 벗긴다(깊이 10까지)
    val state = root match {
      case sql: SQLException => Option(sql.getSQLState).getOrElse("")
      case _                 => ""
    }
    s"${root.getClass.getName}:$state"
  }

  def describeCause(error: Throwable): String = {
    val base = s"${error.getClass.getSimpleName}: ${error.getMessage}"
    error match {
      case sql: SQLException =>
        val state = Option(sql.getSQLState).getOrElse("-")
        s"$base (SQLState=$state${sqlStateHint(state)})"
      case _ => base
    }
  }

  def sqlStateHint(state: String): String =
    if (state.startsWith("08")) " — 접속 · 타임아웃(SQLState 08)"
    else if (state == "42501") " — 권한 없음"
    else if (state.startsWith("42")) " — 스키마 · SQL 오류(테이블 · 칼럼 이름 · 타입)"
    else ""
}
