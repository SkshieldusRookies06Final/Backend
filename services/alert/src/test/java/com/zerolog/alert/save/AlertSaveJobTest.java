package com.zerolog.alert.save;

import static org.assertj.core.api.Assertions.assertThat;

import com.zerolog.alert.AlertDb;
import java.time.Instant;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DriverManagerDataSource;
import org.testcontainers.postgresql.PostgreSQLContainer;
import org.testcontainers.utility.MountableFile;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ObjectNode;

/**
 * 알림 처리 작업의 메시지 하나(G07a-T-002). 실제 PostgreSQL 17에 `alert_service`로 붙는다.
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

    AlertSaveJob job;

    @BeforeEach
    void setUp() throws Exception {
        DB.reset();
        job = new AlertSaveJob(new AlertSaveStore(SERVICE), JSON);
    }

    static String detectionId(int n) {
        return String.format("%064x", n);
    }

    static ObjectNode message(String detectionId) {
        ObjectNode m = JSON.createObjectNode();
        m.put("detection_id", detectionId);
        m.put("rule_id", "R-002");
        m.put("engine", "simple");
        m.put("source_type", "cloudtrail");
        m.put("priority", "P1");
        m.set("group", JSON.valueToTree(Map.of("cloud_account", "123456789012")));
        m.set("matched_rules", JSON.createArrayNode().add("R-002"));
        m.put("occurred_at", "2026-12-22T01:02:03Z");
        m.put("detected_at", "2026-12-22T01:02:05.123Z");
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
    }
}
