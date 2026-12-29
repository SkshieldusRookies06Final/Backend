package com.zerolog.alert.save;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.zerolog.alert.AlertDb;
import java.sql.Connection;
import java.sql.DriverManager;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DriverManagerDataSource;
import org.testcontainers.postgresql.PostgreSQLContainer;
import org.testcontainers.utility.MountableFile;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ObjectNode;

/**
 * 알림 처리 작업의 메시지 하나(G07a-T-002 · G07b-T-001 · G07b-T-002). 실제 PostgreSQL 17에 `alert_service`로 붙는다.
 * DLQ와 기다리기는 가짜로 바꿔 무엇을 보냈는지 · 얼마나 기다렸는지 센다.
 */
class AlertSaveJobTest {

    static final PostgreSQLContainer POSTGRES = new PostgreSQLContainer("postgres:17-alpine")
            .withCopyFileToContainer(MountableFile.forClasspathResource("db/schema.sql"),
                    "/docker-entrypoint-initdb.d/01_schema.sql");

    static {
        POSTGRES.start();
    }

    static final AlertDb DB = new AlertDb(POSTGRES);
    static final JsonMapper JSON = JsonMapper.builder().build();
    static final JdbcTemplate SERVICE = new JdbcTemplate(
            new DriverManagerDataSource(POSTGRES.getJdbcUrl(), "alert_service", "alert_service"));
    static final JdbcTemplate ADMIN = new JdbcTemplate(
            new DriverManagerDataSource(POSTGRES.getJdbcUrl(), POSTGRES.getUsername(), POSTGRES.getPassword()));

    final List<String[]> sent = new ArrayList<>();
    final List<Duration> slept = new ArrayList<>();
    boolean dlqDown;
    AlertSaveJob job;

    @BeforeEach
    void setUp() throws Exception {
        DB.reset();
        DlqSender dlq = (key, original, reason) -> {
            if (dlqDown) {
                throw new DlqSender.DlqSendException("브로커 없음", null);
            }
            sent.add(new String[]{key, original, reason});
        };
        job = new AlertSaveJob(new AlertSaveStore(SERVICE), dlq, JSON,
                List.of(Duration.ofSeconds(1), Duration.ofSeconds(2), Duration.ofSeconds(4)), slept::add);
    }

    @AfterEach
    void dropFailTrigger() {
        ADMIN.execute("DROP TRIGGER IF EXISTS fail_history ON alert.alert_history");
    }

    static String detectionId(int n) {
        return String.format("%064x", n);
    }

    static ObjectNode message(String detectionId) {
        ObjectNode m = DetectionCheckTest.message();
        m.put("detection_id", detectionId);
        return m;
    }

    @Test
    void 탐지_결과_한_건이_NEW_알림_한_건과_이력_한_줄이_된다() {
        ObjectNode m = message(detectionId(1));
        m.put("response", "notify");
        m.put("http_method", "GET");  // 저장하지 않는 필드(ADR-167)

        assertThat(job.handle("t-0@0", m.toString())).isEqualTo(AlertSaveJob.Outcome.SAVED);

        Map<String, Object> row = ADMIN.queryForMap("""
                SELECT detection_id, rule_id, engine, source_type, priority, group_key::text AS g,
                       matched_rules::text AS mr, occurred_at, detected_at, response, status, verdict,
                       assignee_id, ml_probability FROM alert.alerts""");
        assertThat(row.get("detection_id")).isEqualTo(detectionId(1));
        assertThat(row.get("priority")).isEqualTo("P1");
        assertThat(row.get("status")).isEqualTo("NEW");
        assertThat(row.get("g")).isEqualTo("{\"cloud_account\": \"123456789012\"}");
        assertThat(row.get("mr")).isEqualTo("[\"R-002\"]");
        assertThat(((java.sql.Timestamp) row.get("occurred_at")).toInstant()).isEqualTo(Instant.parse("2026-12-22T01:02:03Z"));
        assertThat(row.get("response")).isEqualTo("notify");
        assertThat(row.get("verdict")).isNull();
        assertThat(row.get("assignee_id")).isNull();
        assertThat(row.get("ml_probability")).isNull();

        Map<String, Object> history = ADMIN.queryForMap(
                "SELECT from_status, to_status, changed_by FROM alert.alert_history");
        assertThat(history.get("from_status")).isNull();
        assertThat(history.get("to_status")).isEqualTo("NEW");
        assertThat(history.get("changed_by")).isEqualTo("SYSTEM");
        assertThat(sent).isEmpty();
    }

    @Test
    void response가_없어도_저장된다() {
        assertThat(job.handle("t-0@0", message(detectionId(2)).toString())).isEqualTo(AlertSaveJob.Outcome.SAVED);
        assertThat(ADMIN.queryForObject("SELECT response FROM alert.alerts", String.class)).isNull();
    }

    @Test
    void 같은_규칙_같은_대상의_미종결_알림이_있어도_새_알림이다() throws Exception {
        long before = DB.alert("P1", Instant.parse("2026-12-22T00:00:00Z"));

        assertThat(job.handle("t-0@0", message(detectionId(3)).toString())).isEqualTo(AlertSaveJob.Outcome.SAVED);

        assertThat(ADMIN.queryForObject("SELECT count(*) FROM alert.alerts", Long.class)).isEqualTo(2);
        assertThat(ADMIN.queryForObject("SELECT status FROM alert.alerts WHERE id = ?", String.class, before))
                .isEqualTo("NEW");
    }

    @Test
    void 같은_detection_id는_한_번만_저장되고_이력도_한_줄이다() {
        String m = message(detectionId(4)).toString();
        assertThat(job.handle("t-0@0", m)).isEqualTo(AlertSaveJob.Outcome.SAVED);
        assertThat(job.handle("t-0@1", m)).isEqualTo(AlertSaveJob.Outcome.DUPLICATE);

        assertThat(ADMIN.queryForObject("SELECT count(*) FROM alert.alerts", Long.class)).isEqualTo(1);
        assertThat(ADMIN.queryForObject("SELECT count(*) FROM alert.alert_history", Long.class)).isEqualTo(1);
        assertThat(sent).isEmpty();
    }

    @Test
    void 형식이_틀리면_다시_시도하지_않고_DLQ로_보낸다() {
        ObjectNode bad = message(detectionId(5));
        bad.remove("detection_id");

        assertThat(job.handle("t-0@0", bad.toString())).isEqualTo(AlertSaveJob.Outcome.INVALID);

        assertThat(sent).hasSize(1);
        assertThat(sent.getFirst()).containsExactly("cloudtrail", bad.toString(), "ALERT_INVALID");
        assertThat(slept).isEmpty();
        assertThat(ADMIN.queryForObject("SELECT count(*) FROM alert.alerts", Long.class)).isZero();
    }

    @Test
    void 저장이_계속_실패하면_세_번_다시_시도한_뒤_DLQ로_보낸다() {
        failHistory();
        String m = message(detectionId(6)).toString();

        assertThat(job.handle("t-0@0", m)).isEqualTo(AlertSaveJob.Outcome.SAVE_FAILED);

        assertThat(slept).containsExactly(Duration.ofSeconds(1), Duration.ofSeconds(2), Duration.ofSeconds(4));
        assertThat(ADMIN.queryForObject("SELECT nextval('alert.fail_history_calls')", Long.class))
                .as("저장 시도 횟수 + 1").isEqualTo(5);
        assertThat(sent).hasSize(1);
        assertThat(sent.getFirst()).containsExactly("cloudtrail", m, "ALERT_SAVE_FAILED");
        // 이력이 실패하면 알림도 남지 않는다(한 문장)
        assertThat(ADMIN.queryForObject("SELECT count(*) FROM alert.alerts", Long.class)).isZero();
    }

    @Test
    void 다시_시도_사이에_풀리면_저장된다() {
        failHistory();
        AlertSaveJob healing = new AlertSaveJob(new AlertSaveStore(SERVICE), (k, o, r) -> sent.add(new String[]{k, o, r}),
                JSON, List.of(Duration.ofSeconds(1), Duration.ofSeconds(2), Duration.ofSeconds(4)), d -> {
                    slept.add(d);
                    if (slept.size() == 2) {
                        dropFailTrigger();
                    }
                });

        assertThat(healing.handle("t-0@0", message(detectionId(7)).toString())).isEqualTo(AlertSaveJob.Outcome.SAVED);

        assertThat(slept).hasSize(2);
        assertThat(sent).isEmpty();
        assertThat(ADMIN.queryForObject("SELECT count(*) FROM alert.alerts", Long.class)).isEqualTo(1);
    }

    @Test
    void DLQ로_보내지_못하면_던진다_오프셋을_커밋하지_않게() {
        dlqDown = true;
        assertThatThrownBy(() -> job.handle("t-0@0", "not json"))
                .isInstanceOf(DlqSender.DlqSendException.class);
    }

    /** 시험용 — 이력 INSERT를 늘 실패하게 하고, 시도마다 시퀀스를 하나 올린다(시퀀스는 롤백되지 않는다). */
    static void failHistory() {
        try (Connection c = DriverManager.getConnection(POSTGRES.getJdbcUrl(), POSTGRES.getUsername(), POSTGRES.getPassword())) {
            c.createStatement().execute("""
                    DROP SEQUENCE IF EXISTS alert.fail_history_calls;
                    CREATE SEQUENCE alert.fail_history_calls;
                    CREATE OR REPLACE FUNCTION alert.fail_history() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER AS $$
                    BEGIN
                      PERFORM nextval('alert.fail_history_calls');
                      RAISE EXCEPTION 'test: alert_history insert blocked';
                    END $$;
                    DROP TRIGGER IF EXISTS fail_history ON alert.alert_history;
                    CREATE TRIGGER fail_history BEFORE INSERT ON alert.alert_history
                      FOR EACH ROW EXECUTE FUNCTION alert.fail_history();
                    """);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }
}
