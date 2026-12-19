package detect.loader

import detect.alarm.AlarmSink
import detect.model.RuleSet

import java.util.concurrent.{Executors, ScheduledExecutorService, ThreadFactory, TimeUnit}
import java.util.concurrent.atomic.AtomicBoolean
import scala.util.control.NonFatal

/**
 * 규칙을 **언제** 다시 읽을지 정하는 곳 — 드라이버에서만 돈다.
 *
 * 다시 읽는 때는 둘뿐이다.
 *  - 신호: 규칙 창에서 규칙을 저장하면 백엔드가 명령 토픽에 `rules_changed`를 보내고, 그것을 받은 쪽이 `request()`를 부른다.
 *  - 안전망: 신호가 빠져도(백엔드가 보내기 전에 죽음 · 테이블 직접 수정 · 재시작 중에 지나감) `safetyReloadMillis`마다 한 번은 읽는다.
 *
 * 읽는 일(DB 조회 · 파싱)은 `RuleLoader.refresh()`가 하고, 여기서는 그것을 부를지만 정한다.
 * 배치는 DB를 읽지 않고 `current`(마지막으로 읽은 규칙셋)만 본다 — 읽는 동안에도 executor는 계속 탐지한다.
 * 브로드캐스트 교체는 배치 경계(`DetectJob.processBatch` 시작)에서만 한다. 여기서 바꾸면 도는 중인 배치가 옛 규칙을 잃는다.
 *
 * `tick()`은 한 번 살펴보는 함수라 테스트에서 시계를 바꿔 끼워 직접 부른다. 운영에서는 `start()`가 주기적으로 부른다.
 */
final class RuleRefresher(
    val loader: RuleLoader,
    val safetyReloadMillis: Long,
    clock: () => Long = () => System.currentTimeMillis()
) {
  require(safetyReloadMillis > 0, "safetyReloadMillis 는 0보다 커야 한다")

  // 아직 규칙이 없으면(시작 전 awaitRules를 부르지 않았으면) 첫 tick에 바로 읽는다
  private val requested                  = new AtomicBoolean(loader.current.isEmpty)
  @volatile private var lastAttemptAt   = clock()
  @volatile private var kept: Boolean   = false
  @volatile private var timer: Option[ScheduledExecutorService] = None

  /** 다시 읽어 달라는 신호 — 바로 읽지 않고 다음 `tick`에 읽는다(신호가 몰려도 한 번만 읽는다). */
  def request(): Unit = requested.set(true)

  /**
   * 한 번 살펴본다. 신호가 왔거나 안전망 주기가 지났으면 다시 읽는다.
   * @return 이번에 다시 읽었으면 true
   */
  def tick(): Boolean = {
    val now = clock()
    val due = requested.getAndSet(false) || now - lastAttemptAt >= safetyReloadMillis
    if (!due) return false

    lastAttemptAt = now
    loader.refresh() match {
      case RefreshResult.Loaded(_, _)            => kept = false
      case RefreshResult.KeptLastKnownGood(_, _) => kept = true    // 불통 — 직전 규칙으로 계속(경보는 RuleLoader가 낸다)
      case RefreshResult.ColdStart(_)            => kept = false; requested.set(true)  // 아직 규칙이 없다 — 다음 tick에 또 시도
    }
    true
  }

  /** 배치가 쓸 규칙셋 — 마지막으로 읽은 것. 한 번도 읽지 못했으면 None. */
  def current: Option[RuleSet] = loader.current

  /** 마지막 읽기에서 DB에 닿지 못해 직전 규칙셋으로 계속하고 있는지. */
  def keptLastKnownGood: Boolean = kept

  /** `pollMillis`마다 `tick()`을 부르는 데몬 스레드를 띄운다. 이미 떠 있으면 아무것도 하지 않는다. */
  def start(pollMillis: Long = 1000L): Unit = synchronized {
    if (timer.isEmpty) {
      val factory: ThreadFactory = (r: Runnable) => {
        val t = new Thread(r, "detect-rule-refresher")
        t.setDaemon(true)
        t
      }
      val scheduler = Executors.newSingleThreadScheduledExecutor(factory)
      scheduler.scheduleWithFixedDelay(
        () => try tick() catch { case NonFatal(e) => AlarmSink.logger.warn(s"규칙 다시 읽기 실패 — ${RuleLoader.describeCause(e)}", e) },
        pollMillis, pollMillis, TimeUnit.MILLISECONDS
      )
      timer = Some(scheduler)
    }
  }

  def stop(): Unit = synchronized {
    timer.foreach(_.shutdownNow())
    timer = None
  }
}
