package com.zerolog.alert.save;

import java.time.OffsetDateTime;
import java.util.List;
import java.util.Optional;
import org.springframework.jdbc.core.JdbcTemplate;
import tools.jackson.databind.JsonNode;

/**
 * 메시지 하나를 다루는 순서의 2번 — 알림과 상태 변경 이력 한 줄을 한 문장(한 트랜잭션)으로 쓴다(G07a-T-002).
 * DB 계정은 `alert_service`이고 기본 스키마가 `alert`라 테이블 이름만 적는다(ADR-173).
 * 알림 처리 작업을 켠 파드에만 만든다(AlertSaveConfig). 알림 처리 작업은 행을 만들기만 한다. 상태 · 판정 · 정탐 확률과 만든 행의 메시지 열은 고치지 않는다.
 */
public class AlertSaveStore {

    /** G-07 명세 "저장 문장" 그대로. `detection_id`가 이미 있으면 `ins`가 비어 이력도 쓰지 않는다. */
    static final String SAVE = """
            WITH ins AS (
              INSERT INTO alerts (detection_id, rule_id, engine, source_type, priority,
                                  group_key, matched_rules, occurred_at, detected_at, response)
              VALUES (?, ?, ?, ?, ?, ?::jsonb, ?::jsonb, ?, ?, ?)
              ON CONFLICT ON CONSTRAINT uq_alerts_detection_id DO NOTHING
              RETURNING id
            )
            INSERT INTO alert_history (alert_id, from_status, to_status, changed_by)
            SELECT id, NULL, 'NEW', 'SYSTEM' FROM ins
            RETURNING alert_id
            """;

    private final JdbcTemplate jdbc;

    public AlertSaveStore(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    /**
     * 형식 검사를 통과한 탐지 결과 하나를 저장한다.
     *
     * @return 새로 만든 알림 번호. `detection_id`가 이미 있었으면(중복) 빈 값
     * @throws org.springframework.dao.DataAccessException 저장이 실패했다(다시 시도는 부르는 쪽이 한다)
     */
    public Optional<Long> save(JsonNode m) {
        JsonNode response = m.get("response");
        List<Long> ids = jdbc.query(SAVE, (rs, row) -> rs.getLong(1),
                m.get("detection_id").asString(),
                m.get("rule_id").asString(),
                m.get("engine").asString(),
                m.get("source_type").asString(),
                m.get("priority").asString(),
                m.get("group").toString(),
                m.get("matched_rules").toString(),
                OffsetDateTime.parse(m.get("occurred_at").asString()),
                OffsetDateTime.parse(m.get("detected_at").asString()),
                response == null || response.isNull() ? null : response.asString());
        return ids.stream().findFirst();
    }
}
