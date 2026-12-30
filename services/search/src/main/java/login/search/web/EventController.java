package login.search.web;

import java.time.Instant;
import java.util.List;
import login.search.es.EventSearcher;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import tools.jackson.databind.JsonNode;

/**
 * 이벤트 검색 {@code GET /events}(G-08). 밖에서는 게이트웨이의 {@code /api/events}다.
 *
 * <p>지금은 맞는 기간과 조건만 온다고 본다(G08a-T-003 · G08a-T-004). 쪽 나누기 · {@code as_of} · 원본 빼기는 G-08b,
 * 기간의 오류는 G-08c, 나머지 요청 검사와 저장소 장애는 G-08d가 더한다.
 */
@RestController
class EventController {

    /** 한 쪽의 건수({@code search_page_max}). 쿼리로 바꾸지 않는다. */
    private static final int SEARCH_PAGE_MAX = 20;

    record Page(long total, int page, int size, List<JsonNode> items) {
    }

    private final EventSearcher searcher;

    EventController(EventSearcher searcher) {
        this.searcher = searcher;
    }

    @GetMapping("/events")
    Page search(
            @RequestParam Instant from,
            @RequestParam Instant to,
            @RequestParam(name = "source_type", required = false) String sourceType,
            @RequestParam(name = "src_ip", required = false) String srcIp,
            @RequestParam(required = false) String user,
            @RequestParam(name = "cloud_account", required = false) String cloudAccount) {
        EventSearcher.Conditions conditions = new EventSearcher.Conditions(sourceType, srcIp, user, cloudAccount);
        EventSearcher.Result result = searcher.search(from, to, conditions, SEARCH_PAGE_MAX);
        return new Page(result.total(), 1, SEARCH_PAGE_MAX, result.items());
    }
}
