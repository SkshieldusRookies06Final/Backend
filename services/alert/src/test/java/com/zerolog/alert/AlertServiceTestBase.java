package com.zerolog.alert;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Path;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.testcontainers.postgresql.PostgreSQLContainer;
import org.testcontainers.utility.MountableFile;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * 알림 서비스를 실제 PostgreSQL 17(Testcontainers) 위에 띄워 HTTP로 부르는 시험의 바탕.
 * 스키마와 계정은 컴포즈와 같은 초기화 파일(`data/postgres-init`)로 만든다. 계정 비밀번호는 시험용 값이다.
 * 서비스는 `alert_service` 계정으로 붙는다. 게이트웨이 대신 `X-User-Id`를 직접 붙인다.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
public abstract class AlertServiceTestBase {

    static final PostgreSQLContainer POSTGRES = new PostgreSQLContainer("postgres:17-alpine")
            .withEnv(Map.of(
                    "AUTH_DB_PASSWORD", "auth_service",
                    "DETECT_DB_PASSWORD", "detect_job",
                    "NIFI_DB_PASSWORD", "nifi_enrich",
                    "ALERT_DB_PASSWORD", "alert_service",
                    "REPORT_DB_PASSWORD", "report_service",
                    "ML_EXPORT_DB_PASSWORD", "ml_export"))
            .withCopyFileToContainer(MountableFile.forHostPath(Path.of("../../data/postgres-init"), 0755),
                    "/docker-entrypoint-initdb.d");

    static {
        POSTGRES.start();
    }

    protected static final AlertDb DB = new AlertDb(POSTGRES);
    private static final JsonMapper JSON = JsonMapper.builder().build();
    private static final HttpClient HTTP = HttpClient.newHttpClient();

    @LocalServerPort
    int port;

    @DynamicPropertySource
    static void datasource(DynamicPropertyRegistry registry) {
        registry.add("spring.datasource.url", POSTGRES::getJdbcUrl);
        registry.add("spring.datasource.username", () -> "alert_service");
        registry.add("spring.datasource.password", () -> "alert_service");
    }

    @BeforeEach
    void cleanTables() throws Exception {
        DB.reset();
    }

    /** 요원 한 명으로 GET을 부르고 상태 코드와 JSON 본문을 돌려준다. */
    protected Response get(String path, String userId) throws Exception {
        return send(HttpRequest.newBuilder(URI.create("http://localhost:" + port + path))
                .header("X-User-Id", userId).GET().build());
    }

    /** 요원 한 명으로 JSON 본문을 실어 PATCH를 부른다. */
    protected Response patch(String path, String userId, String body) throws Exception {
        return send(HttpRequest.newBuilder(URI.create("http://localhost:" + port + path))
                .header("X-User-Id", userId).header("Content-Type", "application/json")
                .method("PATCH", HttpRequest.BodyPublishers.ofString(body)).build());
    }

    private static Response send(HttpRequest request) throws Exception {
        HttpResponse<String> r = HTTP.send(request, HttpResponse.BodyHandlers.ofString());
        return new Response(r.statusCode(), r.body().isEmpty() ? null : JSON.readTree(r.body()));
    }

    protected record Response(int status, JsonNode body) {
    }
}
