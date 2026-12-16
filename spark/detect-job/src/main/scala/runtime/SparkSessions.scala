package spark.detectmodel.detect.runtime

import org.apache.spark.sql.SparkSession

import spark.detectmodel.detect.job.DetectConfig

/**
 * 설정에 맞는 SparkSession을 만드는 곳(Windows 로컬 실행용 우회 포함).
 *
 * SparkSession은 한 프로세스에 하나만 있으면 되고, 여기서 정하는 설정들은
 * "로컬 한 대에서 작은 데이터로 굴러가게" 하려는 것들이다. 실행 진입점(DetectJob.main)은
 * 이 함수 하나만 부르면 되고, 플랫폼별 우회는 여기 안에 숨겨 둔다.
 */
object SparkSessions {

  def create(config: DetectConfig): SparkSession = {
    val isWindows = System.getProperty("os.name", "").toLowerCase.contains("win")
    val builder = SparkSession
      .builder()
      .appName("detect-engine — G06a-T-001 규칙 로딩과 최소 대조")
      .master(config.master)
      .config("spark.sql.shuffle.partitions", "4")
      .config("spark.ui.enabled", "false")
    if (isWindows) {
      builder
        .config(
          "spark.sql.streaming.checkpointFileManagerClass",
          "org.apache.spark.sql.execution.streaming.FileSystemBasedCheckpointFileManager")
        .config("spark.hadoop.fs.file.impl", classOf[NoPermLocalFileSystem].getName)
        .config("spark.hadoop.fs.file.impl.disable.cache", "true")
    }
    builder.getOrCreate()
  }
}
