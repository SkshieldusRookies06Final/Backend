package soc.gateway;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.SpringBootTest.WebEnvironment;
import org.springframework.test.web.reactive.server.WebTestClient;

// 1번 포트에는 아무것도 없다.
@SpringBootTest(webEnvironment = WebEnvironment.RANDOM_PORT, properties = {
        "JWT_SECRET=" + Tokens.SECRET, "AUTH_URI=http://127.0.0.1:1"})
class ServiceDownTest {

    @Value("${local.server.port}")
    int port;

    @Test
    void returns503InCommonErrorShapeWhenServiceIsDown() {
        WebTestClient.bindToServer().baseUrl("http://localhost:" + port).build()
                .post().uri("/api/auth/login").exchange()
                .expectStatus().isEqualTo(503)
                .expectBody().json("{\"code\":\"SERVICE_UNAVAILABLE\",\"message\":\"서비스에 닿지 못했습니다\"}");
    }
}
