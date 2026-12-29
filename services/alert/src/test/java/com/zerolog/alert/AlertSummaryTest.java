package com.zerolog.alert;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;

/** G07c-T-004 — 요약 `GET /alerts/summary`. 시험 이름은 스토리 파일(G-07c) 인수조건의 이름과 같다. */
class AlertSummaryTest extends AlertServiceTestBase {

    static final Instant T = Instant.parse("2026-12-14T10:00:00Z");

    @Test
    void test_alert_summary_counts_by_priority() throws Exception {
        DB.alert("P1", T);
        DB.alert("P1", T);
        DB.alert("P2", T);
        DB.ack("P2", T, "agent-b");                                        // 요원 B가 담당인 ACK
        DB.closed("P1", T, "agent-a", "TRUE_POSITIVE");                    // 종결한 P1
        long old = DB.alert("P2", T);                                      // 미종결 P2 가운데 하나는 창보다 먼저 저장
        DB.createdAt(old, Instant.now().minus(61, ChronoUnit.MINUTES));

        Response r = get("/alerts/summary", "agent-a");

        assertThat(r.status()).isEqualTo(200);
        JsonNode s = r.body();
        assertThat(s.path("open_by_priority").toString()).isEqualTo("{\"P1\":2,\"P2\":3,\"P3\":0}");
        assertThat(s.path("open_by_status").toString()).isEqualTo("{\"NEW\":4,\"ACK\":1}");
        assertThat(s.path("recent_by_priority").toString()).isEqualTo("{\"P1\":3,\"P2\":2,\"P3\":0}");
        assertThat(s.path("window_minutes").asInt()).isEqualTo(60);
    }

    /** 종결 수는 등급별로, 담당 요원과 상관없이 센다. 미종결 수에는 들지 않는다. */
    @Test
    void closedCountsByPriority() throws Exception {
        DB.alert("P1", T);
        DB.closed("P1", T, "agent-a", "TRUE_POSITIVE");
        DB.closed("P3", T, "agent-b", "FALSE_POSITIVE");                  // 다른 요원이 종결
        DB.closed("P3", T, "agent-a", "TRUE_POSITIVE");

        JsonNode s = get("/alerts/summary", "agent-a").body();

        assertThat(s.path("closed_by_priority").toString()).isEqualTo("{\"P1\":1,\"P2\":0,\"P3\":2}");
        assertThat(s.path("open_by_priority").toString()).isEqualTo("{\"P1\":1,\"P2\":0,\"P3\":0}");
    }

    /** 알림이 없어도 등급 · 상태가 모두 0으로 실린다. */
    @Test
    void emptySummaryHasAllZeroKeys() throws Exception {
        JsonNode s = get("/alerts/summary", "agent-a").body();

        assertThat(s.path("open_by_priority").toString()).isEqualTo("{\"P1\":0,\"P2\":0,\"P3\":0}");
        assertThat(s.path("open_by_status").toString()).isEqualTo("{\"NEW\":0,\"ACK\":0}");
        assertThat(s.path("closed_by_priority").toString()).isEqualTo("{\"P1\":0,\"P2\":0,\"P3\":0}");
        assertThat(s.path("recent_by_priority").toString()).isEqualTo("{\"P1\":0,\"P2\":0,\"P3\":0}");
    }
}
