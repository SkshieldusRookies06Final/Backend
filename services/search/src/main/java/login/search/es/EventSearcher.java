package login.search.es;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestClient;
import tools.jackson.databind.JsonNode;

/** Elasticsearch에서 기간의 이벤트를 최신순으로 찾는다(G08a-T-003). */
@Component
public class EventSearcher {

    /** 찾은 이벤트. {@code total}은 조건에 맞는 전체 건수, {@code items}는 그 가운데 앞의 {@code size}건이다. */
    public record Result(long total, List<JsonNode> items) {
    }

    private final RestClient elasticsearch;

    EventSearcher(RestClient elasticsearchClient) {
        this.elasticsearch = elasticsearchClient;
    }

    public Result search(Instant from, Instant to, int size) {
        List<String> indices = EventIndices.between(from, to);
        if (indices.isEmpty()) {
            return new Result(0, List.of()); // 색인 이름 없이 부르면 모든 색인을 검색한다
        }
        // 지워졌거나 아직 없는 날짜의 색인은 빼고 찾는다. 하나도 없으면 0건이다.
        JsonNode hits = elasticsearch.post()
                .uri("/{indices}/_search?ignore_unavailable=true&allow_no_indices=true", String.join(",", indices))
                .contentType(MediaType.APPLICATION_JSON)
                .body(query(from, to, size))
                .retrieve()
                .body(JsonNode.class)
                .path("hits");
        List<JsonNode> items = new ArrayList<>();
        hits.path("hits").forEach(hit -> items.add(hit.path("_source")));
        return new Result(hits.path("total").path("value").asLong(), items);
    }

    private static Map<String, Object> query(Instant from, Instant to, int size) {
        return Map.of(
                "query", Map.of("bool", Map.of("filter", List.of(
                        Map.of("range", Map.of("@timestamp", Map.of("gte", from.toString(), "lt", to.toString())))))),
                "sort", List.of(Map.of("@timestamp", "desc"), Map.of("event_id", "desc")),
                "size", size,
                "track_total_hits", true); // 없으면 10,000건에서 세기를 멈춘다
    }
}
