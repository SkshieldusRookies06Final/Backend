package detect.loader

import detect.alarm.AlarmSink
import detect.model.RuleSet

import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.{Executors, ScheduledExecutorService, ThreadFactory, TimeUnit}
import scala.util.control.NonFatal

/** 규칙을 읽는 순간을 정하는 것 ( Spark driver에서 돈다. )
 *
 * 현재 다시 읽는 순간 : rules.changed에서 신호가 온 순간 ( 규칙을 바꿀 때, rules.changed에 신호를 넣는다. )
 * 신호는 규칙이 완전히 적용되기까지, offset을 수정하지 않으며 직전 규칙으로 계속 임무를 수행하며 tick마다 DB에 다시 규칙을 요청한다.
 *
 * 처음 시작할 때는 `RuleLoader.awaitRules`로 먼저 한 번 읽는다.
 * 만약 실패할 시, 읽을 때까지 tick마다 시도한다. ( ColdStart )
 *
 * 여기선 호출만을 하고, 읽는 일은 'RuleLoader.refresh()'의 책임이다.
 *
 * driver는 배치마다 `current`(마지막으로 읽은 규칙셋)를 확인하고 만약 다를 시, 브로드캐스트를 한다.
 * 브로드캐스트 교체는 `DetectJob.processBatch`에서만 한다.
 *
 * `tick()`은 한 번 살펴보는 함수라 테스트에서 직접 부른다.
 */
final class RuleRefresher(val loader: RuleLoader) {

  private val requested                               = new AtomicBoolean(loader.current.isEmpty)
  @volatile private var kept: Boolean                 = false
  private var timer: Option[ScheduledExecutorService] = None

  /** 다시 읽어 달라는 신호 — 바로 읽지 않고 다음 `tick`에 읽는다(신호가 몰려도 한 번만 읽는다). */
  def request(): Unit = requested.set(true)

  /** 배치가 쓸 규칙셋 — 마지막으로 읽은 것. 한 번도 읽지 못했으면 None. */
  def current: Option[RuleSet] = loader.current

  /** 마지막 읽기에서 DB에 닿지 못해 직전 규칙셋으로 계속하고 있는지. */
  def keptLastKnownGood: Boolean = kept

  /**
   * 한 번 살펴본다. 받아 둔 신호가 있으면 다시 읽는다.
   * @return 이번에 다시 읽었으면 true
   */
  def tick(): Boolean = {
    if (!requested.getAndSet(false)) return false

    loader.refresh() match {
      case RefreshResult.Loaded(_, _)            => kept = false
      case RefreshResult.KeptLastKnownGood(_, _) => kept = true;  requested.set(true)  // 불통 — 직전 규칙으로 계속하고, 받은 신호는 다음 tick에 다시 시도(경보는 RuleLoader가 한 번 낸다)
      case RefreshResult.ColdStart(_)            => kept = false; requested.set(true)  // 아직 규칙이 없다 — 다음 tick에 또 시도
    }
    true
  }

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
