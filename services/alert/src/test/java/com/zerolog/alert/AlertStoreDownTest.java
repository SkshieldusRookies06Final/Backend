package com.zerolog.alert;

import static org.assertj.core.api.Assertions.assertThat;

import java.net.ServerSocket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

/**
 * G07d-T-001 — PostgreSQL에 닿지 못하면 목록 · 요약은 503 STORE_UNAVAILABLE이다.
 * 아무것도 듣지 않는 포트를 DB 주소로 준다. 서비스는 DB 없이도 뜬다(initialization-fail-timeout -1).
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class AlertStoreDownTest {

    @LocalServerPort
    int port;

    @DynamicPropertySource
    static void deadDatabase(DynamicPropertyRegistry registry) throws Exception {
        int closedPort;
        try (ServerSocket s = new ServerSocket(0)) {
            closedPort = s.getLocalPort();
        }
        registry.add("spring.datasource.url", () -> "jdbc:postgresql://localhost:" + closedPort + "/zerolog");
        registry.add("spring.datasource.username", () -> "alert_service");
        registry.add("spring.datasource.password", () -> "alert_service");
    }

    private HttpResponse<String> get(String path) throws Exception {
        return HttpClient.newHttpClient().send(
                HttpRequest.newBuilder(URI.create("http://localhost:" + port + path))
                        .header("X-User-Id", "agent-a").GET().build(),
                HttpResponse.BodyHandlers.ofString());
    }

    @Test
    void test_alert_store_down_is_503() throws Exception {
        for (String path : new String[] {"/alerts", "/alerts/summary"}) {
            HttpResponse<String> r = get(path);
            assertThat(r.statusCode()).as(path).isEqualTo(503);
            assertThat(r.body()).as(path).contains("\"code\":\"STORE_UNAVAILABLE\"");
        }
    }

    /** 거르기 검사는 DB에 묻기 전이라 DB가 내려가 있어도 400이 먼저다. */
    @Test
    void invalidFilterIs400EvenWhenStoreIsDown() throws Exception {
        HttpResponse<String> r = get("/alerts?status=PENDING");
        assertThat(r.statusCode()).isEqualTo(400);
        assertThat(r.body()).contains("\"code\":\"INVALID_PARAM\"");
    }
}
