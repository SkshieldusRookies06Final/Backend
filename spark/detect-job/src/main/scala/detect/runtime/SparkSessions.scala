package detect.runtime
import detect.config.DetectConfig

import java.util.Locale

import org.apache.spark.sql.SparkSession

/**
 * 설정에 맞는 SparkSession을 만드는 곳.
 *
 * 로컬 실행은 WSL2 또는 Docker로 통일했다(팀 결정). Windows 네이티브 JVM은 Hadoop이
 * 체크포인트 폴더의 POSIX 권한을 다루지 못해 실패하므로, 시작할 때 분명한 문구로 멈춘다.
 * SparkSession은 한 프로세스에 하나면 되고, 여기 설정은 "로컬 한 대에서 작은 데이터로" 굴러가게 하려는 것이다.
 */
object SparkSessions {

  def create(config: DetectConfig): SparkSession = {
    val os = System.getProperty("os.name", "")
    require(
      !os.toLowerCase(Locale.ROOT).startsWith("windows"),
      s"Windows 네이티브 JVM($os)에서는 실행하지 않는다 — WSL2 터미널이나 Docker에서 실행할 것"
    )

    SparkSession
      .builder()
      .appName("detect-engine")
      .master(config.master)                          // local[*]이면 이 PC의 코어를 모두 쓴다(클러스터면 마스터 URL)
      .config("spark.sql.shuffle.partitions", "4")    // 로컬 소량 데이터라 파티션을 적게 — 200개 기본값은 과하다
      .config("spark.ui.enabled", "false")            // 로컬 실행에 웹 UI는 필요 없다(포트 점유 · 로그 소음 방지)
      .getOrCreate()                                  // 이미 떠 있는 세션이 있으면 그대로 쓴다
  }
}