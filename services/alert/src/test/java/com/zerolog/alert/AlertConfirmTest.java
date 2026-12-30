package com.zerolog.alert;

import static org.assertj.core.api.Assertions.assertThat;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import tools.jackson.databind.JsonNode;

/** G19b-T-001 — 확인 `PATCH /alerts/{id}`. `test_…` 이름은 스토리 파일(G-19b)의 인수조건과 같다. */
class AlertConfirmTest extends AlertServiceTestBase {

    static final Instant AT_10_00 = Instant.parse("2026-12-14T10:00:00Z");
    static final String ACK = "{\"status\":\"ACK\"}";

    private static Connection admin() throws Exception {
        return DriverManager.getConnection(POSTGRES.getJdbcUrl(), POSTGRES.getUsername(), POSTGRES.getPassword());
    }

    private static long count(String sql) throws Exception {
        try (Connection c = admin(); ResultSet rs = c.createStatement().executeQuery(sql)) {
            rs.next();
            return rs.getLong(1);
        }
    }

    /** 알림 행 전체와 이력을 글로 만든 것. 앞뒤를 견줘 아무것도 바뀌지 않았는지 본다. */
    private static String snapshot(long id) throws Exception {
        try (Connection c = admin(); ResultSet rs = c.createStatement().executeQuery("""
                SELECT a::text || coalesce((SELECT string_agg(h::text, '|' ORDER BY h.id)
                                              FROM alert.alert_history h WHERE h.alert_id = a.id), '')
                  FROM alert.alerts a WHERE a.id = """ + " " + id)) {
            rs.next();
            return rs.getString(1);
        }
    }

    private static void assertError(Response r, int status, String code) {
        assertThat(r.status()).isEqualTo(status);
        assertThat(r.body().path("code").asString()).isEqualTo(code);
    }

    @Test
    void test_alert_open_moves_new_to_ack() throws Exception {
        long id = DB.alert("P1", AT_10_00);
        DB.execute("INSERT INTO alert.alert_history (alert_id, to_status, changed_by, changed_at) "
                + "VALUES (" + id + ", 'NEW', 'SYSTEM', '2026-12-14T10:00:03Z')");
        DB.execute("UPDATE alert.alerts SET updated_at = '2026-12-14T10:00:03Z' WHERE id = " + id);

        Response r = patch("/alerts/" + id, "agent-a", ACK);

        assertThat(r.status()).isEqualTo(200);
        assertThat(r.body().path("status").asString()).isEqualTo("ACK");
        assertThat(r.body().path("assignee_id").asString()).isEqualTo("agent-a");
        assertThat(Instant.parse(r.body().path("updated_at").asString())).isAfter(Instant.parse("2026-12-14T10:00:03Z"));
        JsonNode history = r.body().path("history");
        assertThat(history.size()).isEqualTo(2);
        assertThat(history.get(1).path("from_status").asString()).isEqualTo("NEW");
        assertThat(history.get(1).path("to_status").asString()).isEqualTo("ACK");
        assertThat(history.get(1).path("changed_by").asString()).isEqualTo("agent-a");
        // 본문은 상세 응답 모양이고, 저장된 것과 같다
        assertThat(r.body()).isEqualTo(get("/alerts/" + id, "agent-a").body());
    }

    /** 다른 연결로 그 행을 잠가 두 확인이 정말로 겹치게 한 뒤 푼다. */
    @Test
    void test_alert_open_concurrent_first_wins() throws Exception {
        long id = DB.alert("P1", AT_10_00);
        Map<String, Future<Response>> calls;
        try (ExecutorService pool = Executors.newFixedThreadPool(2); Connection holder = admin()) {
            holder.setAutoCommit(false);
            holder.createStatement().execute("SELECT 1 FROM alert.alerts WHERE id = " + id + " FOR UPDATE");
            calls = Map.of(
                    "agent-a", pool.submit(() -> patch("/alerts/" + id, "agent-a", ACK)),
                    "agent-b", pool.submit(() -> patch("/alerts/" + id, "agent-b", ACK)));
            long deadline = System.nanoTime() + 10_000_000_000L;
            while (count("SELECT count(*) FROM pg_stat_activity WHERE usename = 'alert_service' AND wait_event_type = 'Lock'") < 2) {
                assertThat(System.nanoTime()).as("두 요청이 10초 안에 겹쳐야 한다").isLessThan(deadline);
                Thread.sleep(20);
            }
            holder.rollback();
        }

        List<String> winners = calls.keySet().stream().filter(agent -> calls.get(agent).resultNow().status() == 200).toList();
        assertThat(winners).hasSize(1);
        String winner = winners.get(0);
        assertError(calls.get(winner.equals("agent-a") ? "agent-b" : "agent-a").get(), 409, "INVALID_TRANSITION");
        JsonNode after = get("/alerts/" + id, winner).body();
        assertThat(after.path("status").asString()).isEqualTo("ACK");
        assertThat(after.path("assignee_id").asString()).isEqualTo(winner);
        assertThat(after.path("history").size()).isEqualTo(1);
        assertThat(after.path("history").get(0).path("changed_by").asString()).isEqualTo(winner);
    }

    /** 담당 요원이 다시 불러도 ACK → ACK는 없다(ADR-119). */
    @Test
    void confirmingAckOrClosedIs409AndChangesNothing() throws Exception {
        for (long id : new long[] {DB.ack("P1", AT_10_00, "agent-a"), DB.closed("P1", AT_10_00, "agent-a", "BENIGN")}) {
            String before = snapshot(id);
            for (String agent : List.of("agent-a", "agent-b")) {
                assertError(patch("/alerts/" + id, agent, ACK), 409, "INVALID_TRANSITION");
            }
            assertThat(snapshot(id)).isEqualTo(before);
        }
    }

    @Test
    void unknownIdIs404() throws Exception {
        assertError(patch("/alerts/999999", "agent-a", ACK), 404, "NOT_FOUND");
        assertError(patch("/alerts/abc", "agent-a", ACK), 404, "NOT_FOUND");
    }

    @ParameterizedTest
    @ValueSource(strings = {"{}", "{\"status\":null}", "{\"status\":\"\"}", "{\"status\":\"NEW\"}", "{\"status\":\"ack\"}",
            "", "null", "not json"})
    void otherStatusIs400AndChangesNothing(String body) throws Exception {
        long id = DB.alert("P1", AT_10_00);
        String before = snapshot(id);
        assertError(patch("/alerts/" + id, "agent-a", body), 400, "INVALID_PARAM");
        assertThat(snapshot(id)).isEqualTo(before);
    }

    @Test
    void verdictAndMemoAreIgnoredWhenConfirming() throws Exception {
        long id = DB.alert("P1", AT_10_00);
        Response r = patch("/alerts/" + id, "agent-a", "{\"status\":\"ACK\",\"verdict\":\"BENIGN\",\"memo\":\"x\"}");
        assertThat(r.status()).isEqualTo(200);
        assertThat(r.body().get("verdict").isNull()).isTrue();
        assertThat(r.body().path("history").get(0).get("memo").isNull()).isTrue();
    }

    /** 이력을 쓰지 못하면 상태도 되돌아간다 — 한 트랜잭션이다. */
    @Test
    void statusRollsBackWhenHistoryCannotBeWritten() throws Exception {
        long id = DB.alert("P1", AT_10_00);
        String before = snapshot(id);
        DB.execute("ALTER TABLE alert.alert_history ADD CONSTRAINT test_block CHECK (to_status <> 'ACK')");
        try {
            assertThat(patch("/alerts/" + id, "agent-a", ACK).status()).isEqualTo(500);
        } finally {
            DB.execute("ALTER TABLE alert.alert_history DROP CONSTRAINT test_block");
        }
        assertThat(snapshot(id)).isEqualTo(before);
    }
}
