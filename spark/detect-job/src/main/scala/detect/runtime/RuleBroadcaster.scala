package detect.runtime
import detect.model.RuleSet

import org.apache.spark.broadcast.Broadcast
import org.apache.spark.sql.SparkSession

import scala.util.control.NonFatal


/**
 * 규칙셋을 executor로 내보내는 곳 — **서명이 바뀌었을 때만** 새로 브로드캐스트한다.
 *
 * 규칙은 신호 · 안전망 주기에 다시 읽고(`RuleRefresher`), 배치마다 시작할 때 여기를 부른다. 내용이 그대로면
 * 직전 브로드캐스트를 그대로 쓴다(재배포하지 않는다). 브로드캐스트는 드라이버에 살아 있는 동안 유효하다.
 * 옛 브로드캐스트를 바로 `destroy()`하므로 **배치 경계(배치 시작)에서만** 불러야 한다 — 도는 중인 배치가 옛 규칙을 잃지 않게.
 * 브로드캐스트를 다시 하지 않는 이유: 규칙이 그대로인데 매 배치 수 MB를 executor로 밀면
 * 네트워크와 메모리를 축내기만 하고 대조 결과는 달라지지 않는다.
 */
final class RuleBroadcaster(spark: SparkSession) {

  private var current: Option[(String, Broadcast[RuleSet])] = None
  private var deployCount: Long                            = 0L

  def acquire(ruleSet: RuleSet): (Broadcast[RuleSet], Boolean) = current match {
    case Some((signature, broadcast)) if signature == ruleSet.signature =>
      (broadcast, false)
    case previous =>
      val fresh = spark.sparkContext.broadcast(ruleSet)
      current = Some((ruleSet.signature, fresh))
      deployCount += 1
      previous.foreach { case (_, old) =>
        try old.destroy()
        catch { case NonFatal(_) => () }
      }
      (fresh, true)
  }

  def deployments: Long = deployCount

  def release(): Unit = {
    current.foreach { case (_, broadcast) =>
      try broadcast.destroy()
      catch { case NonFatal(_) => () }
    }
    current = None
  }
}
