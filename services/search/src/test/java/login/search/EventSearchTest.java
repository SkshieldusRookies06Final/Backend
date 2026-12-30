package login.search;

import static org.assertj.core.api.Assertions.assertThat;

import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * G08a-T-003 · G08a-T-004 단위 테스트 — 가짜 Elasticsearch(이 프로세스의 HTTP 서버)에 보낸 요청과 돌려준 응답의 모양을 본다.
 * 실제로 찾고 정렬하는지는 인수 시험(tests/acceptance/search/의 test_search_range.py · test_search_filters.py)이 본다.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class EventSearchTest {

    record Call(String method, URI uri, String body) {
    }

    private static final List<Call> calls = new CopyOnWriteArrayList<>();
    private static final HttpServer es = fakeElasticsearch();
    private static volatile String answer;

    @Value("${local.server.port}")
    int port;

    @Autowired
    JsonMapper json;

    private final HttpClient http = HttpClient.newHttpClient();

    private static HttpServer fakeElasticsearch() {
        try {
            HttpServer server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
            server.createContext("/", exchange -> {
                String body = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
                calls.add(new Call(exchange.getRequestMethod(), exchange.getRequestURI(), body));
                byte[] bytes = answer.getBytes(StandardCharsets.UTF_8);
                exchange.getResponseHeaders().set("Content-Type", "application/json; charset=UTF-8");
                exchange.sendResponseHeaders(200, bytes.length);
                exchange.getResponseBody().write(bytes);
                exchange.close();
            });
            server.start();
            return server;
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    @DynamicPropertySource
    static void elasticsearchUrl(DynamicPropertyRegistry registry) {
        registry.add("search.elasticsearch.url", () -> "http://127.0.0.1:" + es.getAddress().getPort());
    }

    @BeforeEach
    void reset() {
        calls.clear();
        answer = """
                {"hits":{"total":{"value":0,"relation":"eq"},"hits":[]}}""";
    }

    @AfterAll
    static void stop() {
        es.stop(0);
    }

    private JsonNode search(String from, String to) throws Exception {
        return search(from, to, "");
    }

    private JsonNode search(String from, String to, String conditions) throws Exception {
        HttpResponse<String> res = http.send(
                HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/events?from=" + from + "&to=" + to + conditions))
                        .header("X-User-Id", "kim01").build(),
                HttpResponse.BodyHandlers.ofString());
        assertThat(res.statusCode()).isEqualTo(200);
        return json.readTree(res.body());
    }

    @Test
    void 기간이_걸친_색인만_최신순으로_정확한_건수와_함께_찾는다() throws Exception {
        search("2026-12-14T14:00:00Z", "2026-12-14T16:00:00Z");

        assertThat(calls).hasSize(1);
        Call call = calls.getFirst();
        assertThat(call.method()).isEqualTo("POST");
        assertThat(call.uri().getPath()).isEqualTo("/events-2026.12.14,events-2026.12.15/_search");
        assertThat(call.uri().getQuery()).isEqualTo("ignore_unavailable=true&allow_no_indices=true");
        assertThat(json.readTree(call.body())).isEqualTo(json.readTree("""
                {"query":{"bool":{"filter":[
                   {"range":{"@timestamp":{"gte":"2026-12-14T14:00:00Z","lt":"2026-12-14T16:00:00Z"}}}]}},
                 "sort":[{"@timestamp":"desc"},{"event_id":"desc"}],
                 "size":20,
                 "track_total_hits":true}"""));
    }

    @Test
    void 준_조건을_모두_기간과_함께_정확히_같은_값으로_거른다() throws Exception {
        // 값은 " Kim+a%/한"과 "ec2.amazonaws.com"이다. 앞의 빈칸 · 대문자를 바꾸지 않고 넘긴다.
        search("2026-12-14T05:00:00Z", "2026-12-14T06:00:00Z",
                "&cloud_account=012345678901&user=%20Kim%2Ba%25%2F%ED%95%9C&src_ip=ec2.amazonaws.com&source_type=cloudtrail");

        assertThat(json.readTree(calls.getFirst().body()).at("/query")).isEqualTo(json.readTree("""
                {"bool":{"filter":[
                   {"range":{"@timestamp":{"gte":"2026-12-14T05:00:00Z","lt":"2026-12-14T06:00:00Z"}}},
                   {"term":{"source_type":"cloudtrail"}},
                   {"term":{"src_ip":"ec2.amazonaws.com"}},
                   {"term":{"user":" Kim+a%/한"}},
                   {"term":{"cloud_account":"012345678901"}}]}}"""));
    }

    @Test
    void 준_조건만_거른다() throws Exception {
        search("2026-12-14T05:00:00Z", "2026-12-14T06:00:00Z", "&user=kim");

        assertThat(json.readTree(calls.getFirst().body()).at("/query/bool/filter")).isEqualTo(json.readTree("""
                [{"range":{"@timestamp":{"gte":"2026-12-14T05:00:00Z","lt":"2026-12-14T06:00:00Z"}}},
                 {"term":{"user":"kim"}}]"""));
    }

    @Test
    void 전체_건수와_이벤트를_저장된_차례대로_싣는다() throws Exception {
        answer = """
                {"hits":{"total":{"value":12345,"relation":"eq"},"hits":[
                  {"_index":"events-2026.12.14","_id":"b","_source":{"event_id":"b","dst_port":[{"gte":20,"lte":25}],"user":null}},
                  {"_index":"events-2026.12.14","_id":"a","_source":{"event_id":"a","message":"한글"}}]}}""";

        assertThat(search("2026-12-14T05:00:00Z", "2026-12-14T06:00:00Z")).isEqualTo(json.readTree("""
                {"total":12345,"page":1,"size":20,"items":[
                  {"event_id":"b","dst_port":[{"gte":20,"lte":25}],"user":null},
                  {"event_id":"a","message":"한글"}]}"""));
    }

    @Test
    void 시작과_끝이_같으면_저장소를_부르지_않고_빈_결과다() throws Exception {
        assertThat(search("2026-12-14T05:00:00Z", "2026-12-14T05:00:00Z"))
                .isEqualTo(json.readTree("{\"total\":0,\"page\":1,\"size\":20,\"items\":[]}"));
        assertThat(calls).isEmpty();
    }
}
