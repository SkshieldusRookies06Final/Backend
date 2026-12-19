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

lazy val sparkJdk17Opens = Seq(
  "java.lang", "java.lang.invoke", "java.lang.reflect", "java.io", "java.net", "java.nio",
  "java.util", "java.util.concurrent", "java.util.concurrent.atomic",
  "sun.nio.ch", "sun.nio.cs", "sun.security.action", "sun.util.calendar"
).map(p => s"--add-opens=java.base/$p=ALL-UNNAMED")

lazy val detectJob = (project in file("detect-job"))
  .settings(common)
  .settings(
    libraryDependencies ++= Seq(
      "org.postgresql" %  "postgresql" % "42.7.10",          
      "com.google.re2j" % "re2j"       % "1.8",               // 조건 regex · not_regex — 선형 시간 정규식(공격자가 고른 입력으로 탐지를 멈출 수 없다)
      "org.scalatest"  %% "scalatest"  % "3.2.19" % Test
    ),
    Test / fork := true,
    Test / javaOptions ++= sparkJdk17Opens,
    // spark-sql이 Provided라 sbt run에서는 클래스패스에 직접 넣어 준다
    Compile / run := Defaults.runTask(Compile / fullClasspath, Compile / run / mainClass, Compile / run / runner).evaluated,
    run / fork := true,
    run / javaOptions ++= sparkJdk17Opens
  )

lazy val alertWriter = (project in file("alert-writer")).settings(common)