package com.zerolog.alert;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.when;

import com.zerolog.alert.alert.AlertRepository;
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
import org.springframework.test.context.bean.override.mockito.MockitoBean;

/** ADR-180 — 예상하지 못한 오류는 500 INTERNAL_ERROR이고, 원인은 응답에 싣지 않는다. 요청 오류(404 · 405)는 그대로다. */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class AlertInternalErrorTest {

    @LocalServerPort
    int port;

    @MockitoBean
    AlertRepository alerts;

    @DynamicPropertySource
    static void noDatabase(DynamicPropertyRegistry registry) throws Exception {
        int closedPort;
        try (ServerSocket s = new ServerSocket(0)) {
            closedPort = s.getLocalPort();
        }
        registry.add("spring.datasource.url", () -> "jdbc:postgresql://localhost:" + closedPort + "/zerolog");
    }

    private HttpResponse<String> call(String method, String path) throws Exception {
        return HttpClient.newHttpClient().send(
                HttpRequest.newBuilder(URI.create("http://localhost:" + port + path))
                        .header("X-User-Id", "agent-a").method(method, HttpRequest.BodyPublishers.noBody()).build(),
                HttpResponse.BodyHandlers.ofString());
    }

    @Test
    void unexpectedErrorIs500InternalErrorWithoutCause() throws Exception {
        when(alerts.summary()).thenThrow(new IllegalStateException("secret-cause"));

        HttpResponse<String> r = call("GET", "/alerts/summary");

        assertThat(r.statusCode()).isEqualTo(500);
        assertThat(r.body()).contains("\"code\":\"INTERNAL_ERROR\"").doesNotContain("secret-cause");
    }

    @Test
    void unknownPathStays404() throws Exception {
        HttpResponse<String> r = call("GET", "/alerts/nope/nope");
        assertThat(r.statusCode()).isEqualTo(404);
        assertThat(r.body()).contains("\"code\":\"NOT_FOUND\"");
    }

    @Test
    void wrongMethodStays405() throws Exception {
        assertThat(call("DELETE", "/alerts").statusCode()).isEqualTo(405);
    }
}
