package login.search.es;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestClient;
import tools.jackson.databind.JsonNode;

/** Elasticsearch에서 기간과 조건이 모두 맞는 이벤트를 최신순으로 찾는다(G08a-T-003 · G08a-T-004). */
@Component
public class EventSearcher {

    /** 찾은 이벤트. {@code total}은 조건에 맞는 전체 건수, {@code items}는 그 가운데 앞의 {@code size}건이다. */
    public record Result(long total, List<JsonNode> items) {
    }

    /** 거르는 조건. 이벤트의 값과 정확히 같은 것만 찾는다. null이면 그 조건을 보지 않는다. */
    public record Conditions(String sourceType, String srcIp, String user, String cloudAccount) {
    }

    private final RestClient elasticsearch;

    EventSearcher(RestClient elasticsearchClient) {
        this.elasticsearch = elasticsearchClient;
    }

    public Result search(Instant from, Instant to, Conditions conditions, int size) {
        List<String> indices = EventIndices.between(from, to);
        if (indices.isEmpty()) {
            return new Result(0, List.of()); // 색인 이름 없이 부르면 모든 색인을 검색한다
        }
        // 지워졌거나 아직 없는 날짜의 색인은 빼고 찾는다. 하나도 없으면 0건이다.
        JsonNode hits = elasticsearch.post()
                .uri("/{indices}/_search?ignore_unavailable=true&allow_no_indices=true", String.join(",", indices))
                .contentType(MediaType.APPLICATION_JSON)
                .body(query(from, to, conditions, size))
                .retrieve()
                .body(JsonNode.class)
                .path("hits");
        List<JsonNode> items = new ArrayList<>();
        hits.path("hits").forEach(hit -> items.add(hit.path("_source")));
        return new Result(hits.path("total").path("value").asLong(), items);
    }

    private static Map<String, Object> query(Instant from, Instant to, Conditions conditions, int size) {
        List<Map<String, Object>> filter = new ArrayList<>(); // 모두 맞아야 한다(AND)
        filter.add(Map.of("range", Map.of("@timestamp", Map.of("gte", from.toString(), "lt", to.toString()))));
        addTerm(filter, "source_type", conditions.sourceType());
        addTerm(filter, "src_ip", conditions.srcIp()); // 색인 타입이 keyword라 IP가 아닌 값도 찾는다(ADR-131)
        addTerm(filter, "user", conditions.user());
        addTerm(filter, "cloud_account", conditions.cloudAccount());
        return Map.of(
                "query", Map.of("bool", Map.of("filter", filter)),
                "sort", List.of(Map.of("@timestamp", "desc"), Map.of("event_id", "desc")),
                "size", size,
                "track_total_hits", true); // 없으면 10,000건에서 세기를 멈춘다
    }

    private static void addTerm(List<Map<String, Object>> filter, String field, String value) {
        if (value != null) {
            filter.add(Map.of("term", Map.of(field, value)));
        }
    }
}
