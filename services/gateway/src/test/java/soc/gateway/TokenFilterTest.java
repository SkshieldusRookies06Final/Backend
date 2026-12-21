package soc.gateway;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.net.URI;
import java.time.Instant;
import java.util.Base64;

import com.nimbusds.jose.JWSAlgorithm;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.SpringBootTest.WebEnvironment;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.reactive.server.WebTestClient;

@SpringBootTest(webEnvironment = WebEnvironment.RANDOM_PORT, properties = "JWT_SECRET=" + Tokens.SECRET)
class TokenFilterTest {

    static final StubServer auth = new StubServer("auth");
    static final StubServer web = new StubServer("web");

    @DynamicPropertySource
    static void uris(DynamicPropertyRegistry registry) {
        registry.add("AUTH_URI", auth::uri);
        registry.add("WEB_URI", web::uri);
    }

    @Value("${local.server.port}")
    int port;

    WebTestClient client;

    @BeforeEach
    void setUp() {
        auth.clear();
        web.clear();
        client = WebTestClient.bindToServer().baseUrl("http://localhost:" + port).build();
    }

    void assertRejected(String authorization) {
        var request = client.get().uri("/api/auth/me");
        if (authorization != null) {
            request = request.header("Authorization", authorization);
        }
        request.exchange().expectStatus().isUnauthorized()
                .expectBody().jsonPath("$.code").isEqualTo("UNAUTHORIZED").jsonPath("$.message").isNotEmpty();
        assertThat(auth.path).as("서비스로 보내지 않는다").isNull();
    }

    @Test
    void addsTokenSubjectAsXUserId() {
        client.get().uri("/api/auth/me")
                .header("Authorization", "Bearer " + Tokens.valid("analyst1"))
                .header("X-User-Id", "victim")
                .exchange().expectStatus().isOk();
        assertThat(auth.headers.get("X-User-Id")).containsExactly("analyst1");
    }

    @Test
    void returns401WhenTokenIsMissingOrMalformed() {
        assertRejected(null);
        assertRejected("Bearer ");
        assertRejected("Bearer not-a-jwt");
        assertRejected("Basic " + Tokens.valid("analyst1"));
    }

    @Test
    void returns401WhenTokenExpiredEvenByOneSecond() {
        assertRejected("Bearer " + Tokens.sign(JWSAlgorithm.HS256, Tokens.SECRET, "a", Instant.now().minusSeconds(1)));
    }

    @Test
    void returns401WhenTokenHasNoExpirationOrSubject() {
        assertRejected("Bearer " + Tokens.sign(JWSAlgorithm.HS256, Tokens.SECRET, "a", null));
        assertRejected("Bearer " + Tokens.valid(null));
    }

    @Test
    void returns401WhenTokenIsSignedWithAnotherKey() {
        assertRejected("Bearer " + Tokens.sign(JWSAlgorithm.HS256, "x".repeat(64), "a", Instant.now().plusSeconds(60)));
    }

    @Test
    void returns401WhenTokenIsNotHs256() {
        assertRejected("Bearer " + Tokens.sign(JWSAlgorithm.HS512, Tokens.SECRET, "a", Instant.now().plusSeconds(60)));
        var encoder = Base64.getUrlEncoder().withoutPadding();
        assertRejected("Bearer " + encoder.encodeToString("{\"alg\":\"none\"}".getBytes()) + "."
                + encoder.encodeToString("{\"sub\":\"a\",\"exp\":9999999999}".getBytes()) + ".");
    }

    @ParameterizedTest
    @ValueSource(strings = {"/api/auth/login", "/api/auth/signup"})
    void allowsSignupAndLoginWithoutTokenOnlyByPost(String path) {
        client.post().uri(path).exchange().expectStatus().isOk();
        client.get().uri(path).exchange().expectStatus().isUnauthorized();
    }

    // 경로를 비틀어 확인을 건너뛰려는 요청. 막히거나(401) 화면으로 가야지, 인증 서비스에 닿으면 안 된다.
    @ParameterizedTest
    @ValueSource(strings = {"/%61pi/auth/me", "/api;x=1/auth/me", "/api/%61uth/me", "//api/auth/me", "/API/auth/me",
            "/api/auth/login/../me", "/api/auth/login/%2e%2e/me", "/x/../api/auth/me", "/api/auth/login;/../me"})
    void manipulatedPathCannotReachServiceWithoutToken(String path) {
        client.get().uri(URI.create("http://localhost:" + port + path)).exchange();
        assertThat(auth.path).isNull();
    }

    @Test
    void failsStartupWhenSecretIsShorterThan32Bytes() {
        assertThatThrownBy(() -> new TokenFilter("a".repeat(31)))
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("JWT_SECRET");
    }
}
