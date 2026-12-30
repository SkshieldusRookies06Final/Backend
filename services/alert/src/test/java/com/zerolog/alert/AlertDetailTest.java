package com.zerolog.alert;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;

/** G19a-T-001 — 상세 `GET /alerts/{id}`. `test_…` 이름은 스토리 파일(G-19a)의 인수조건과 같다. */
class AlertDetailTest extends AlertServiceTestBase {

    static final Instant AT_10_00 = Instant.parse("2026-12-14T10:00:00Z");

    /** 시험 준비로 상태 변경 이력 한 줄을 직접 넣는다. */
    private static void history(long id, String from, String to, String by, String at) throws Exception {
        DB.execute("INSERT INTO alert.alert_history (alert_id, from_status, to_status, changed_by, changed_at) VALUES (%d, %s, '%s', '%s', '%s')"
                .formatted(id, from == null ? "NULL" : "'" + from + "'", to, by, at));
    }

    private static long ackedWithHistory(String agent) throws Exception {
        long id = DB.ack("P1", AT_10_00, agent);
        // 늦은 줄을 먼저 넣어 순서를 changed_at으로 정하는지 본다
        history(id, "NEW", "ACK", agent, "2026-12-14T10:05:00Z");
        history(id, null, "NEW", "SYSTEM", "2026-12-14T10:00:03Z");
        return id;
    }

    private static void group(long id, String json) throws Exception {
        DB.execute("UPDATE alert.alerts SET group_key = '" + json + "'::jsonb WHERE id = " + id);
    }

    private void assertNotFound(String path, String agent) throws Exception {
        Response r = get(path, agent);
        assertThat(r.status()).as(path).isEqualTo(404);
        assertThat(r.body().path("code").asString()).as(path).isEqualTo("NOT_FOUND");
    }

    @Test
    void test_alert_detail_has_evidence_query_and_history() throws Exception {
        long id = ackedWithHistory("agent-a");

        Response r = get("/alerts/" + id, "agent-a");

        assertThat(r.status()).isEqualTo(200);
        JsonNode evidence = r.body().path("evidence");
        assertThat(evidence.path("group").toString()).isEqualTo("{\"src_ip\":\"203.0.113.7\"}");
        assertThat(evidence.path("source_type").asString()).isEqualTo("cloudtrail");
        assertThat(evidence.path("from").asString()).isEqualTo("2026-12-14T09:30:00Z");
        assertThat(evidence.path("to").asString()).isEqualTo("2026-12-14T10:30:00Z");
        JsonNode history = r.body().path("history");
        assertThat(history.size()).isEqualTo(2);
        assertThat(history.get(0).toString()).isEqualTo("{\"from_status\":null,\"to_status\":\"NEW\",\"memo\":null,"
                + "\"changed_by\":\"SYSTEM\",\"changed_at\":\"2026-12-14T10:00:03Z\"}");
        assertThat(history.get(1).path("from_status").asString()).isEqualTo("NEW");
        assertThat(history.get(1).path("to_status").asString()).isEqualTo("ACK");
        assertThat(history.get(1).path("changed_by").asString()).isEqualTo("agent-a");
    }

    @Test
    void test_alert_unknown_id_is_404() throws Exception {
        assertNotFound("/alerts/999999", "agent-a");
        assertNotFound("/alerts/abc", "agent-a");
        assertNotFound("/alerts/99999999999999999999", "agent-a");
    }

    @Test
    void test_alert_detail_of_others_ack_is_404() throws Exception {
        long id = ackedWithHistory("agent-a");
        JsonNode before = get("/alerts/" + id, "agent-a").body();

        assertNotFound("/alerts/" + id, "agent-b");

        JsonNode after = get("/alerts/" + id, "agent-a").body();
        assertThat(after).isEqualTo(before);
        assertThat(after.path("status").asString()).isEqualTo("ACK");
        assertThat(after.path("assignee_id").asString()).isEqualTo("agent-a");
        assertThat(after.path("history").size()).isEqualTo(2);
    }

    @Test
    void test_alert_detail_includes_probability() throws Exception {
        long empty = DB.alert("P1", AT_10_00, "R-002", null, "ACK", "agent-a", null);
        long filled = DB.alert("P1", AT_10_00, "R-002", 0.87, "ACK", "agent-a", null);

        Response r1 = get("/alerts/" + empty, "agent-a");
        Response r2 = get("/alerts/" + filled, "agent-a");

        assertThat(r1.status()).isEqualTo(200);
        assertThat(r1.body().has("ml_probability")).isTrue();
        assertThat(r1.body().get("ml_probability").isNull()).isTrue();
        assertThat(r2.status()).isEqualTo(200);
        assertThat(r2.body().path("ml_probability").asDouble()).isEqualTo(0.87);
    }

    /** 상세 응답은 목록의 알림 하나와 같은 필드에 `evidence` · `history`를 더한 것이다. */
    @Test
    void detailIsListItemPlusTwoFields() throws Exception {
        DB.rule("R-002", "루트 계정 사용");
        long id = DB.alert("P1", AT_10_00);
        JsonNode item = get("/alerts", "agent-a").body().path("items").get(0);

        JsonNode detail = get("/alerts/" + id, "agent-a").body();

        List<String> expected = new ArrayList<>(item.propertyNames());
        expected.add("evidence");
        expected.add("history");
        assertThat(new ArrayList<>(detail.propertyNames())).containsExactlyElementsOf(expected);
        item.propertyNames().forEach(name -> assertThat(detail.get(name)).as(name).isEqualTo(item.get(name)));
    }

    /** NEW · CLOSED는 누구에게나 준다. 읽어도 상태가 그대로다. */
    @Test
    void newAndClosedAreVisibleToAnyoneAndUnchanged() throws Exception {
        long fresh = DB.alert("P1", AT_10_00);
        long closed = DB.closed("P1", AT_10_00, "agent-a", "TRUE_POSITIVE");

        assertThat(get("/alerts/" + fresh, "agent-b").status()).isEqualTo(200);
        JsonNode again = get("/alerts/" + fresh, "agent-b").body();
        assertThat(again.path("status").asString()).isEqualTo("NEW");
        assertThat(again.get("assignee_id").isNull()).isTrue();
        assertThat(again.path("history").isArray()).isTrue();
        assertThat(again.path("history").size()).isZero();

        JsonNode done = get("/alerts/" + closed, "agent-b").body();
        assertThat(done.path("status").asString()).isEqualTo("CLOSED");
        assertThat(done.path("assignee_id").asString()).isEqualTo("agent-a");
    }

    /** 값이 빈 키는 근거 조건에서만 빠진다. 알림의 `group`은 그대로다(화면이 안내를 띄우는 데 쓴다). */
    @Test
    void blankGroupValuesAreLeftOutOfEvidence() throws Exception {
        long id = DB.alert("P1", AT_10_00);
        for (String blank : new String[] {"null", "\"\"", "\"  \""}) {
            group(id, "{\"src_ip\": " + blank + "}");
            JsonNode body = get("/alerts/" + id, "agent-a").body();
            assertThat(body.path("evidence").path("group").toString()).as(blank).isEqualTo("{}");
            assertThat(body.path("group").has("src_ip")).as(blank).isTrue();
        }
        group(id, "{\"user\": \"\", \"src_ip\": \"203.0.113.7\"}");
        assertThat(get("/alerts/" + id, "agent-a").body().path("evidence").path("group").toString())
                .isEqualTo("{\"src_ip\":\"203.0.113.7\"}");
    }
}
