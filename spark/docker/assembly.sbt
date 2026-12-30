// 이미지를 만들 때만 spark/ 에 들어간다. spark-sql은 Provided라 빠지고(실행 이미지에 있다) 나머지 의존성이 jar에 들어간다.
LocalProject("detectJob") / assembly / assemblyJarName := "detect-job.jar"
LocalProject("detectJob") / assembly / mainClass := Some("detect.job.DetectJob")
LocalProject("detectJob") / assembly / test := {}
LocalProject("detectJob") / assembly / assemblyMergeStrategy := {
  case PathList("META-INF", "services", _ @_*) => MergeStrategy.concat
  case PathList("META-INF", _ @_*)             => MergeStrategy.discard
  case "module-info.class"                      => MergeStrategy.discard
  case _                                        => MergeStrategy.first
}
