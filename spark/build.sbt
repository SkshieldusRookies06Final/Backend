// 탐지 작업(detect-job)과 알림 처리 작업(alert-writer).
// Spark 3.5.1(기본 설계서 구성요소와 버전). Scala는 Spark 3.5.1 공식 배포판이 쓰는 2.12 계열이다(공통 결정 기록 ADR-156).
// sbt 버전은 project/build.properties에 있다.
ThisBuild / scalaVersion := "2.12.18"

val sparkVersion = "3.5.1"

lazy val common = Seq(
  libraryDependencies ++= Seq(
    "org.apache.spark" %% "spark-sql"            % sparkVersion % Provided,
    "org.apache.spark" %% "spark-sql-kafka-0-10" % sparkVersion
  )
)

lazy val detectJob   = (project in file("detect-job")).settings(common)
lazy val alertWriter = (project in file("alert-writer")).settings(common)
