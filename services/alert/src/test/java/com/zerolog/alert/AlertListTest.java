package com.zerolog.alert;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;

/**
 * G07c-T-002 — 목록 `GET /alerts`. 시험 이름은 스토리 파일(G-07c) 인수조건의 이름과 같다.
 * 인수조건은 시험 컨테이너(G02a-T-004)가 생기면 pytest로도 돌린다.
 */
class AlertListTest extends AlertServiceTestBase {

    static final Instant AT_10_00 = Instant.parse("2026-12-14T10:00:00Z");

    private static List<Long> ids(JsonNode body) {
        List<Long> ids = new ArrayList<>();
        body.path("items").forEach(item -> ids.add(item.path("id").asLong()));
        return ids;
    }

    @Test
    void test_alert_list_orders_by_priority_then_occurred_at() throws Exception {
        long p2 = DB.alert("P2", AT_10_00.plus(5, ChronoUnit.MINUTES));
        long p1At1000 = DB.alert("P1", AT_10_00);
        long p1At1003 = DB.alert("P1", AT_10_00.plus(3, ChronoUnit.MINUTES));

        Response r = get("/alerts", "agent-a");

        assertThat(r.status()).isEqualTo(200);
        assertThat(ids(r.body())).containsExactly(p1At1003, p1At1000, p2);
    }

    @Test
    void test_alert_list_includes_probability_field() throws Exception {
        long empty = DB.alert("P1", AT_10_00.plusSeconds(1), "R-002", null);
        long filled = DB.alert("P1", AT_10_00, "R-002", 0.87);

        JsonNode items = get("/alerts", "agent-a").body().path("items");

        assertThat(items.get(0).path("id").asLong()).isEqualTo(empty);
        assertThat(items.get(0).has("ml_probability")).isTrue();
        assertThat(items.get(0).get("ml_probability").isNull()).isTrue();
        assertThat(items.get(1).path("id").asLong()).isEqualTo(filled);
        assertThat(items.get(1).path("ml_probability").asDouble()).isEqualTo(0.87);
    }

    @Test
    void test_alert_list_capped_at_limit() throws Exception {
        for (int i = 0; i < 100; i++) {
            DB.alert("P1", AT_10_00.plusSeconds(i));
        }
        DB.alert("P2", AT_10_00.plus(1, ChronoUnit.HOURS));   // 101번째 — 등급이 낮아 잘린다

        JsonNode body = get("/alerts", "agent-a").body();

        assertThat(body.path("items").size()).isEqualTo(100);
        assertThat(body.path("total").asLong()).isEqualTo(101);
        body.path("items").forEach(item -> assertThat(item.path("priority").asString()).isEqualTo("P1"));
        assertThat(body.path("items").get(0).path("occurred_at").asString()).isEqualTo("2026-12-14T10:01:39Z");
    }

    @Test
    void test_alert_list_includes_rule_name() throws Exception {
        DB.rule("R-002", "루트 계정 사용");
        long known = DB.alert("P1", AT_10_00.plusSeconds(1), "R-002", null);
        long unknown = DB.alert("P1", AT_10_00, "R-999", null);

        JsonNode items = get("/alerts", "agent-a").body().path("items");

        assertThat(items.get(0).path("id").asLong()).isEqualTo(known);
        assertThat(items.get(0).path("rule_name").asString()).isEqualTo("루트 계정 사용");
        assertThat(items.get(1).path("id").asLong()).isEqualTo(unknown);
        assertThat(items.get(1).path("rule_name").asString()).isEqualTo("R-999");
        items.forEach(item -> assertThat(item.has("title")).isFalse());
    }

    /** 알림 응답 모양(02-3_Alert.md) — 18칸, 빈 값은 null, 시각은 UTC Z. */
    @Test
    void responseShapeMatchesSpec() throws Exception {
        DB.alert("P1", AT_10_00);

        JsonNode item = get("/alerts", "agent-a").body().path("items").get(0);

        List<String> fields = new ArrayList<>();
        item.propertyNames().forEach(fields::add);
        assertThat(fields).containsExactly("id", "detection_id", "rule_id", "rule_name", "engine", "source_type",
                "priority", "group", "matched_rules", "occurred_at", "detected_at", "response", "status", "verdict",
                "assignee_id", "ml_probability", "created_at", "updated_at");
        assertThat(item.path("occurred_at").asString()).isEqualTo("2026-12-14T10:00:00Z");
        assertThat(item.path("group").path("src_ip").asString()).isEqualTo("203.0.113.7");
        assertThat(item.path("matched_rules").get(0).path("rule_id").asString()).isEqualTo("R-002");
        assertThat(item.get("assignee_id").isNull()).isTrue();
        assertThat(item.get("response").isNull()).isTrue();
    }
}
