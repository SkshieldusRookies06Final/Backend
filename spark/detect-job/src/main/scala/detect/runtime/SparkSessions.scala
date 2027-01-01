package detect.runtime
import detect.config.DetectConfig

import java.util.Locale

import org.apache.spark.sql.SparkSession

/** 설정에 맞는 SparkSession을 만드는 곳. */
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
      .master(config.master)
      .config("spark.sql.shuffle.partitions", "4")
      .config("spark.ui.enabled", "false")
      .getOrCreate()
  }
}