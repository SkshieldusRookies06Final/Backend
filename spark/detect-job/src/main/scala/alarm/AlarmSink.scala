package spark.detectmodel.detect.alarm
import scala.collection.mutable

import org.slf4j.LoggerFactory

/**
 * 시스템 이상(예: 규칙 DB 접속 불통)이 생겼을 때 경보를 보내는 공통 창구.
 * 실제 실행 때는 로그로 남기고, 테스트 때는 메모리에 모아 검증하려고 인터페이스로 분리했다.
 * Spark에서 객체가 직렬화될 수 있도록 Serializable을 상속한다.
 */
trait AlarmSink extends Serializable {
  def alarm(name: String, message: String): Unit
}

object AlarmSink {

  private[detect] val logger = LoggerFactory.getLogger("mantor.detect.alarm")

  object Slf4j extends AlarmSink {
    override def alarm(name: String, message: String): Unit =
      logger.warn(s"[ALARM] $name — $message")
  }

  /**
   * 테스트용: 로그를 찍는 대신 내부 목록(buffer)에 경보를 차곡차곡 모아 둔다.
   * 테스트 코드에서 "DB가 끊겼을 때 경보가 실제로 몇 번 울렸는지" 확인할 때 사용한다.
   */
  final class Collecting extends AlarmSink {
    private val buffer = mutable.ArrayBuffer.empty[(String, String)]

    // 여러 스레드가 동시에 경보를 추가하거나 읽어도 데이터가 꼬이지 않게 잠금(synchronized) 처리
    override def alarm(name: String, message: String): Unit = buffer.synchronized {
      buffer.append((name, message))
    }

    def alarms: Vector[(String, String)] = buffer.synchronized(buffer.toVector) // 쌓인 (이름, 내용) 전체
    def names: Vector[String]            = alarms.map(_._1)                     // 경보 이름 목록만 추출
    def count(name: String): Int         = names.count(_ == name)               // 특정 경보가 울린 횟수
    def clear(): Unit                    = buffer.synchronized(buffer.clear())  // 다음 테스트를 위해 비우기
  }
}