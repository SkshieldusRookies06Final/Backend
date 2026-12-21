# 알림 서비스 이미지. 알림 처리 작업(G-07a)도 같은 이미지로 띄운다(ADR-176).
# 저장소 맨 위에서 빌드한다: docker build -f services/alert/Dockerfile -t zerolog/alert .

FROM eclipse-temurin:21-jdk AS build
WORKDIR /src
COPY gradlew settings.gradle build.gradle ./
COPY gradle gradle
# settings.gradle이 서비스 다섯을 모두 넣어서 폴더가 있어야 한다. 다른 서비스는 build.gradle만 들어온다(Dockerfile.dockerignore)
COPY services services
RUN chmod +x gradlew && ./gradlew --no-daemon -q :services:alert:bootJar

FROM eclipse-temurin:21-jre
RUN useradd --system --uid 10001 alert
WORKDIR /app
COPY --from=build /src/services/alert/build/libs/alert.jar app.jar
USER alert
EXPOSE 8080
ENTRYPOINT ["java", "-jar", "/app/app.jar"]
