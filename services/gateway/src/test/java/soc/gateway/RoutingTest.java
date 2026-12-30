package soc.gateway;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.SpringBootTest.WebEnvironment;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.reactive.server.WebTestClient;

// 클라우드(쿠버네티스)에서도 X-Forwarded-For를 같은 규칙으로 읽는지 보려고 플랫폼을 쿠버네티스로 둔다.
@SpringBootTest(webEnvironment = WebEnvironment.RANDOM_PORT, properties = {
        "spring.main.cloud-platform=kubernetes", "JWT_SECRET=" + Tokens.SECRET})
class RoutingTest {

    static final StubServer auth = new StubServer("auth");
    static final StubServer report = new StubServer("report");
    static final StubServer web = new StubServer("web");

    @DynamicPropertySource
    static void uris(DynamicPropertyRegistry registry) {
        registry.add("AUTH_URI", auth::uri);
        registry.add("REPORT_URI", report::uri);
        registry.add("WEB_URI", web::uri);
    }

    @Value("${local.server.port}")
    int port;

    WebTestClient client;

    @BeforeEach
    void setUp() {
        auth.clear();
        report.clear();
        web.clear();
        client = WebTestClient.bindToServer().baseUrl("http://localhost:" + port).build();
    }

    @Test
    void routesAuthPathToAuthServiceWithoutApiPrefix() {
        client.post().uri("/api/auth/signup").exchange().expectBody(String.class).isEqualTo("auth");
        assertThat(auth.path).isEqualTo("/auth/signup");
    }

    @Test
    void routesGroundTruthToReportServiceWithTokenSubject() {
        client.post().uri("/api/ground-truth").header("Authorization", "Bearer " + Tokens.valid("analyst1"))
                .header("X-User-Id", "victim").exchange().expectBody(String.class).isEqualTo("report");
        assertThat(report.path).isEqualTo("/ground-truth");
        assertThat(report.headers.get("X-User-Id")).containsExactly("analyst1");
    }

    @Test
    void routesNonApiRequestToWeb() {
        for (String path : new String[] {"/", "/login", "/assets/index.js", "/apix"}) {
            client.get().uri(path).exchange().expectBody(String.class).isEqualTo("web");
            assertThat(web.path).isEqualTo(path);
        }
    }

    @Test
    void doesNotRouteUnknownApiPathToWeb() {
        client.get().uri("/api/unknown").header("Authorization", "Bearer " + Tokens.valid("analyst1")).exchange().expectStatus().isNotFound();
        assertThat(web.path).isNull();
    }

    @Test
    void replacesIncomingXClientIpWithLastXForwardedForValue() {
        client.post().uri("/api/auth/login")
                .header("X-Client-Ip", "6.6.6.6")
                .header("X-Forwarded-For", "1.1.1.1, 2.2.2.2")
                .exchange().expectStatus().isOk();
        assertThat(auth.headers.get("X-Client-Ip")).containsExactly("2.2.2.2");
    }

    @Test
    void usesLastValueOfLastLineWhenXForwardedForHasMultipleLines() {
        client.post().uri("/api/auth/login")
                .header("X-Forwarded-For", "1.1.1.1", "3.3.3.3, 4.4.4.4")
                .exchange().expectStatus().isOk();
        assertThat(auth.headers.get("X-Client-Ip")).containsExactly("4.4.4.4");
    }

    @Test
    void usesPeerAddressWhenXForwardedForIsMissing() {
        client.post().uri("/api/auth/login").header("X-Client-Ip", "6.6.6.6").exchange().expectStatus().isOk();
        assertThat(auth.headers.getFirst("X-Client-Ip")).isIn("127.0.0.1", "0:0:0:0:0:0:0:1");
    }

    @Test
    void removesIncomingXUserId() {
        client.post().uri("/api/auth/login").header("X-User-Id", "victim").exchange().expectStatus().isOk();
        assertThat(auth.headers.get("X-User-Id")).isNull();
    }

    @Test
    void unknownApiPathUsesCommonErrorShape() {
        String token = "Bearer " + Tokens.valid("analyst1");
        client.get().uri("/api/unknown").header("Authorization", token).exchange()
                .expectStatus().isNotFound().expectBody().jsonPath("$.code").isEqualTo("NOT_FOUND");
    }
}
