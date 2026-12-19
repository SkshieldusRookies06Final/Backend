package detect.config

import org.scalatest.funsuite.AnyFunSuite
import org.scalatest.matchers.should.Matchers

class DetectConfigSpec extends AnyFunSuite with Matchers {

  private val base = Map("DETECT_DLQ_TOPIC" -> "dlq.detect", "DETECT_DB_PASSWORD" -> "pw")

  test("필수 값만 주면 기본값으로 만들어진다") {
    val c = DetectConfig.fromEnv(base)
    c.db.connectTimeoutSeconds shouldBe 5
    c.ruleWaitMillis shouldBe 60000L
    c.startingOffsets shouldBe "earliest"
    c.commandTopic shouldBe "kafka.command"        // 임시 이름 — 배포 설정으로 바꾼다
    c.ruleSafetyReloadMillis shouldBe 300000L      // 신호가 없어도 5분마다 한 번은 다시 읽는다
  }

  test("명령 토픽 이름과 안전망 주기는 환경 변수로 바꾼다") {
    val c = DetectConfig.fromEnv(base ++ Map("DETECT_COMMAND_TOPIC" -> "detect.commands", "DETECT_RULE_SAFETY_RELOAD_SECONDS" -> "60"))
    c.commandTopic shouldBe "detect.commands"
    c.ruleSafetyReloadMillis shouldBe 60000L
  }

  test("안전망 주기가 10초보다 짧으면 키 이름과 함께 거부된다") {
    val e = intercept[IllegalArgumentException] {
      DetectConfig.fromEnv(base + ("DETECT_RULE_SAFETY_RELOAD_SECONDS" -> "5"))
    }
    e.getMessage should include("DETECT_RULE_SAFETY_RELOAD_SECONDS")
  }

  test("DB 타임아웃 0은 키 이름과 함께 거부된다") {
    val e = intercept[IllegalArgumentException] {
      DetectConfig.fromEnv(base + ("DETECT_DB_TIMEOUT_SECONDS" -> "0"))
    }
    e.getMessage should include("DETECT_DB_TIMEOUT_SECONDS")
  }

  test("필수 값이 없으면 키 이름이 나온다") {
    val e = intercept[IllegalArgumentException] { DetectConfig.fromEnv(Map.empty) }
    e.getMessage should include("DETECT_DLQ_TOPIC")
    e.getMessage should include("DETECT_DB_PASSWORD")
  }

  test("틀린 값 여러 개는 한 번에 모두 보고된다") {
    val e = intercept[IllegalArgumentException] {
      DetectConfig.fromEnv(base ++ Map(
        "DETECT_DB_TIMEOUT_SECONDS" -> "0",
        "DETECT_TRIGGER"            -> "abc",
        "DETECT_LOG_LEVEL"          -> "LOUD"
      ))
    }
    e.getMessage should include("설정 오류 3건")
    e.getMessage should include("DETECT_DB_TIMEOUT_SECONDS")
    e.getMessage should include("DETECT_TRIGGER")
    e.getMessage should include("DETECT_LOG_LEVEL")
  }
}