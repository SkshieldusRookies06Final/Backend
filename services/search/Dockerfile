# 이벤트 검색 서비스(G08a-T-001). 저장소 루트에서 빌드한다(Gradle 멀티 모듈): docker build -f services/search/Dockerfile .
FROM eclipse-temurin:21-jdk AS build
WORKDIR /src
COPY gradlew settings.gradle build.gradle ./
COPY gradle gradle
COPY services services
RUN sh gradlew --no-daemon :services:search:bootJar

FROM eclipse-temurin:21-jre-alpine
RUN adduser -D -H app
USER app
COPY --from=build /src/services/search/build/libs/app.jar /app.jar
EXPOSE 8080
ENTRYPOINT ["java", "-jar", "/app.jar"]
