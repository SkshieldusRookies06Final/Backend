package com.zerolog.alert.save;

import static com.zerolog.alert.save.AlertSaveJobTest.ADMIN;
import static com.zerolog.alert.save.AlertSaveJobTest.DB;
import static com.zerolog.alert.save.AlertSaveJobTest.JSON;
import static com.zerolog.alert.save.AlertSaveJobTest.SERVICE;
import static com.zerolog.alert.save.AlertSaveJobTest.detectionId;
import static com.zerolog.alert.save.AlertSaveJobTest.message;
import static org.assertj.core.api.Assertions.assertThat;

import java.sql.Timestamp;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.node.ObjectNode;

/**
 * 메시지 하나를 다루는 순서의 5번 — 언제 정탐 확률을 요청하는가(G07a-T-004), 받은 확률을 어떻게 저장하는가.
 * AlertSaveJobTest의 PostgreSQL 17 컨테이너를 같이 쓴다. ML 요청은 가짜로 바꿔 무엇을 요청했는지 센다.
 */
class AlertSaveProbabilityTest {

    record Asked(long alertId, String message) {
    }

    final List<Asked> asked = new ArrayList<>();
    final List<String[]> dlq = new ArrayList<>();
    final List<Duration> slept = new ArrayList<>();
    AlertSaveJob job;

    @BeforeEach
    void setUp() throws Exception {
        DB.reset();
        job = newJob((id, m) -> asked.add(new Asked(id, m)));
    }

    @AfterEach
    void dropFailTrigger() {
        ADMIN.execute("DROP TRIGGER IF EXISTS fail_history ON alert.alert_history");
    }

    AlertSaveJob newJob(ProbabilityRequester requester) {
        return new AlertSaveJob(new AlertSaveStore(SERVICE), (k, o, r) -> dlq.add(new String[]{k, o, r}), JSON,
                List.of(Duration.ofSeconds(1), Duration.ofSeconds(2), Duration.ofSeconds(4)), slept::add, requester);
    }

    long onlyAlertId() {
        return ADMIN.queryForObject("SELECT id FROM alert.alerts", Long.class);
    }

    @Test
    void 한_건_규칙의_새_알림이면_그_알림_번호와_받은_메시지_그대로_요청한다() {
        ObjectNode m = message(detectionId(101));
        m.put("http_method", "GET");
        m.put("url_path", "/rest/products/search");
        m.put("url_query", "q=1");
        String value = m.toString();

        assertThat(job.handle("t-0@0", value)).isEqualTo(AlertSaveJob.Outcome.SAVED);

        assertThat(asked).containsExactly(new Asked(onlyAlertId(), value));
    }

    @Test
    void 건수_규칙_알림은_요청하지_않는다() {
        ObjectNode m = message(detectionId(102));
        m.put("engine", "threshold");
        m.put("rule_id", "R-101");

        assertThat(job.handle("t-0@0", m.toString())).isEqualTo(AlertSaveJob.Outcome.SAVED);

        assertThat(asked).isEmpty();
    }

    @Test
    void 같은_detection_id가_또_오면_다시_요청하지_않는다() {
        String value = message(detectionId(103)).toString();
        job.handle("t-0@0", value);
        assertThat(job.handle("t-0@1", value)).isEqualTo(AlertSaveJob.Outcome.DUPLICATE);

        assertThat(asked).hasSize(1);
    }

    @Test
    void 형식이_틀리거나_저장에_실패하면_요청하지_않는다() {
        ObjectNode bad = message(detectionId(104));
        bad.remove("detection_id");
        assertThat(job.handle("t-0@0", bad.toString())).isEqualTo(AlertSaveJob.Outcome.INVALID);

        AlertSaveJobTest.failHistory();
        assertThat(job.handle("t-0@1", message(detectionId(105)).toString()))
                .isEqualTo(AlertSaveJob.Outcome.SAVE_FAILED);

        assertThat(asked).isEmpty();
    }

    @Test
    void 요청이_던져도_알림은_저장되고_DLQ로_가지_않는다() {
        AlertSaveJob throwing = newJob((id, m) -> {
            throw new IllegalStateException("ML 없음");
        });

        assertThat(throwing.handle("t-0@0", message(detectionId(106)).toString()))
                .isEqualTo(AlertSaveJob.Outcome.SAVED);

        assertThat(ADMIN.queryForObject("SELECT count(*) FROM alert.alerts", Long.class)).isEqualTo(1);
        assertThat(dlq).isEmpty();
    }

    @Test
    void 받은_확률은_ml_probability만_고치고_상태_고친_시각_이력은_그대로다() throws Exception {
        job.handle("t-0@0", message(detectionId(107)).toString());
        long id = onlyAlertId();
        Map<String, Object> before = ADMIN.queryForMap("SELECT status, updated_at FROM alert.alerts WHERE id = ?", id);
        Thread.sleep(20);  // 고친 시각이 바뀌었다면 차이가 보이게

        // 알림 처리 작업의 DB 계정(alert_service)으로 쓴다 — 권한이 ml_probability 열에 있는지도 본다
        assertThat(new ProbabilityStore(SERVICE).save(id, 0.87)).isEqualTo(1);

        Map<String, Object> after = ADMIN.queryForMap(
                "SELECT status, updated_at, ml_probability FROM alert.alerts WHERE id = ?", id);
        assertThat(after.get("ml_probability")).isEqualTo(0.87);
        assertThat(after.get("status")).isEqualTo(before.get("status")).isEqualTo("NEW");
        assertThat(((Timestamp) after.get("updated_at")).toInstant())
                .isEqualTo(((Timestamp) before.get("updated_at")).toInstant());
        assertThat(ADMIN.queryForObject("SELECT count(*) FROM alert.alert_history WHERE alert_id = ?", Long.class, id))
                .isEqualTo(1);
    }

    @Test
    void 없는_알림이면_아무것도_고치지_않는다() {
        assertThat(new ProbabilityStore(SERVICE).save(999_999, 0.5)).isZero();
    }
}
