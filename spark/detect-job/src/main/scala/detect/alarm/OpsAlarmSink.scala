package detect.alarm

import org.slf4j.LoggerFactory

import scala.collection.mutable

/** 알람의 기본 형태 ( 인터페이스 ) */
trait OpsAlarmSink {
  def alarm(name: String, message: String): Unit
}

/** 알람 생성  */
object OpsAlarmSink {
  private[detect] val logger = LoggerFactory.getLogger("detect.alarm")

  /** 실제 실행용: 경보를 WARN 레벨 로그로 출력한다. */
  object OperationLog extends OpsAlarmSink {
    override def alarm(name: String, message: String): Unit =
      logger.warn(s"[ALARM] $name — $message")
  }

  /** 테스트용: 로그를 찍는 대신 내부 목록(buffer)에 경보를 차곡차곡 모아 둔다. */
  final class TestLog extends OpsAlarmSink {
    private val buffer = mutable.ArrayBuffer.empty[(String, String)]

    // 여러 스레드가 동시에 경보를 추가하거나 읽어도 데이터가 꼬이지 않게 잠금(synchronized) 처리
    override def alarm(name: String, message: String): Unit = buffer.synchronized {
      buffer.append((name, message))
    }

    def alarms: Vector[(String, String)] = buffer.synchronized(buffer.toVector)       // 쌓인 (이름, 내용) 전체
    def names: Vector[String]            = alarms.map(_._1)                           // 경보 이름 목록만 추출
    def count(name: String): Int = buffer.synchronized(buffer.count(_._1 == name))    // 특정 경보가 울린 횟수
    def clear(): Unit                    = buffer.synchronized(buffer.clear())        // 다음 테스트를 위해 비우기
  }
}