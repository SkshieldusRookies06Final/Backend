package login.search;

import static org.assertj.core.api.Assertions.assertThat;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.core.env.Environment;

/**
 * G08a-T-001 단위 테스트 — 서비스를 실제 포트로 띄우고 HTTP로 부른다.
 * Elasticsearch 주소는 아무것도 듣지 않는 포트로 둔다(ES가 멈춘 상태).
 */
@SpringBootTest(
        webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
        properties = "search.elasticsearch.url=http://127.0.0.1:1")
class SearchSkeletonTest {

    @Value("${local.server.port}")
    int port;

    @Autowired
    Environment env;

    private final HttpClient http = HttpClient.newHttpClient();

    private HttpResponse<String> get(String path, String userId) throws Exception {
        HttpRequest.Builder b = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + path)).GET();
        if (userId != null) {
            b.header("X-User-Id", userId);
        }
        return http.send(b.build(), HttpResponse.BodyHandlers.ofString());
    }

    @Test
    void 사용자_식별자가_없으면_401_UNAUTHORIZED() throws Exception {
        HttpResponse<String> res = get("/events", null);

        assertThat(res.statusCode()).isEqualTo(401);
        assertThat(res.headers().firstValue("Content-Type")).hasValueSatisfying(
                v -> assertThat(v).startsWith("application/json"));
        assertThat(res.body()).isEqualTo("{\"code\":\"UNAUTHORIZED\",\"message\":\"인증이 필요합니다.\"}");
    }

    @Test
    void 사용자_식별자가_공백뿐이면_401() throws Exception {
        assertThat(get("/events", "   ").statusCode()).isEqualTo(401);
    }

    @Test
    void 한_건_조회_경로도_같은_검사를_받는다() throws Exception {
        assertThat(get("/events/abc", null).statusCode()).isEqualTo(401);
    }

    @Test
    void 사용자_식별자가_있으면_거르지_않는다() throws Exception {
        // 기간이 없는 요청의 응답은 G-08c가 정한다. 여기서는 401이 아니기만 하면 된다.
        assertThat(get("/events", "kim01").statusCode()).isNotEqualTo(401);
    }

    @Test
    void ES가_멈춰도_준비_확인은_200() throws Exception {
        HttpResponse<String> res = get("/actuator/health/readiness", null);

        assertThat(res.statusCode()).isEqualTo(200);
        assertThat(res.body()).contains("\"UP\"");
    }

    @Test
    void 살아_있음_확인도_사용자_식별자_없이_열린다() throws Exception {
        assertThat(get("/actuator/health/liveness", null).statusCode()).isEqualTo(200);
    }

    @Test
    void graceful_종료_20초() {
        assertThat(env.getProperty("server.shutdown")).isEqualTo("graceful");
        assertThat(env.getProperty("spring.lifecycle.timeout-per-shutdown-phase")).isEqualTo("20s");
    }
}
