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

/** G19a-T-001 — PostgreSQL에 닿지 못하면 상세는 503 STORE_UNAVAILABLE이다. 아무것도 듣지 않는 포트를 DB 주소로 준다. */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class AlertDetailStoreDownTest {

    @LocalServerPort
    int port;

    @DynamicPropertySource
    static void deadDatabase(DynamicPropertyRegistry registry) throws Exception {
        int closedPort;
        try (ServerSocket s = new ServerSocket(0)) {
            closedPort = s.getLocalPort();
        }
        registry.add("spring.datasource.url", () -> "jdbc:postgresql://localhost:" + closedPort + "/zerolog");
    }

    @Test
    void detailIs503WhenStoreIsDown() throws Exception {
        HttpResponse<String> r = HttpClient.newHttpClient().send(
                HttpRequest.newBuilder(URI.create("http://localhost:" + port + "/alerts/1"))
                        .header("X-User-Id", "agent-a").GET().build(),
                HttpResponse.BodyHandlers.ofString());
        assertThat(r.statusCode()).isEqualTo(503);
        assertThat(r.body()).contains("\"code\":\"STORE_UNAVAILABLE\"");
    }
}
