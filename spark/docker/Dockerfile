# 탐지 작업(detect-job) 이미지(G-11a). 빌드 폴더는 spark/다. 쓰는 법: bash scripts/ci/images.sh build detect-job
# build.sbt에는 jar로 묶는 설정이 없다. 이미지를 만들 때만 이 폴더의 설정 둘을 넣는다 — 개발자의 sbt test에는 영향이 없다.
# 처음 형태는 infra의 infra_03/k8s/spark(G-03)에서 가져왔다.
FROM sbtscala/scala-sbt:eclipse-temurin-17.0.21.1_2_1.13.2_2.12.21 AS build
WORKDIR /src
COPY . .
RUN cp docker/plugins.sbt project/zz-docker-plugins.sbt && cp docker/assembly.sbt zz-docker-assembly.sbt
RUN sbt -batch detectJob/assembly
# 묶다가 빠지면 빌드는 되고 띄울 때 죽는다. 여기서 본다: 시작 클래스와 Spark가 Kafka를 찾는 등록 파일
RUN mkdir /check && cd /check && jar xf /src/detect-job/target/scala-2.12/detect-job.jar \
 && test -f detect/job/DetectJob.class \
 && grep -q KafkaSourceProvider META-INF/services/org.apache.spark.sql.sources.DataSourceRegister \
 && grep -q org.postgresql.Driver META-INF/services/java.sql.Driver

FROM apache/spark:3.5.1-scala2.12-java17-ubuntu
COPY --from=build /src/detect-job/target/scala-2.12/detect-job.jar /opt/app/detect-job.jar
USER spark
ENTRYPOINT ["/opt/spark/bin/spark-submit", "--master", "local[*]", "--class", "detect.job.DetectJob", "/opt/app/detect-job.jar"]
