package com.zerolog.alert;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.sql.Types;
import java.time.Instant;
import java.util.UUID;
import org.testcontainers.postgresql.PostgreSQLContainer;

/**
 * 시험 준비 도우미 — 관리 계정으로 알림을 DB에 직접 넣는다(인수조건의 "시험 준비로 DB에 직접 넣은 알림").
 * 관리 계정은 기본 스키마가 없으므로 테이블에 스키마 이름을 붙인다(ADR-173).
 * 상태와 열의 관계(ck_alerts_status_columns)는 부르는 쪽이 지킨다.
 */
public final class AlertDb {

    private final PostgreSQLContainer postgres;

    public AlertDb(PostgreSQLContainer postgres) {
        this.postgres = postgres;
    }

    private Connection admin() throws SQLException {
        return DriverManager.getConnection(postgres.getJdbcUrl(), postgres.getUsername(), postgres.getPassword());
    }

    public void reset() throws SQLException {
        try (Connection c = admin()) {
            c.createStatement().execute("TRUNCATE alert.alert_history, alert.alerts, detect.detect_rules RESTART IDENTITY CASCADE");
        }
    }

    /** 규칙 한 건. 알림 서비스는 `id` · `name`만 읽는다. 나머지는 테이블의 필수 열을 채우는 값이다. */
    public void rule(String id, String name) throws SQLException {
        try (Connection c = admin();
             PreparedStatement ps = c.prepareStatement("""
                     INSERT INTO detect.detect_rules (id, name, engine, source_types, condition, priority, group_by)
                     VALUES (?, ?, 'simple', '{cloudtrail}', '{}', 'P1', 'src_ip')
                     """)) {
            ps.setString(1, id);
            ps.setString(2, name);
            ps.executeUpdate();
        }
    }

    /**
     * 알림 한 건을 넣고 id를 돌려준다. 상태와 열의 관계(ck_alerts_status_columns)를 지켜 넣는다 —
     * NEW는 담당 요원 · 판정이 없고, ACK는 담당 요원만, CLOSED는 둘 다 있다.
     */
    public long alert(String priority, Instant occurredAt, String ruleId, Double probability,
                      String status, String assignee, String verdict) throws SQLException {
        String group = "{\"src_ip\": \"203.0.113.7\"}";
        String sql = """
                INSERT INTO alert.alerts (detection_id, rule_id, engine, source_type, priority, group_key, matched_rules,
                                    occurred_at, detected_at, ml_probability, status, assignee_id, verdict)
                VALUES (?, ?, 'simple', 'cloudtrail', ?, ?::jsonb, ?::jsonb, ?, ?, ?, ?, ?, ?) RETURNING id
                """;
        try (Connection c = admin(); PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setString(1, detectionId());
            ps.setString(2, ruleId);
            ps.setString(3, priority);
            ps.setString(4, group);
            ps.setString(5, "[{\"rule_id\":\"" + ruleId + "\",\"priority\":\"" + priority + "\",\"group\":" + group + "}]");
            ps.setTimestamp(6, Timestamp.from(occurredAt));
            ps.setTimestamp(7, Timestamp.from(occurredAt.plusSeconds(2)));
            if (probability == null) ps.setNull(8, Types.DOUBLE); else ps.setDouble(8, probability);
            ps.setString(9, status);
            ps.setString(10, assignee);
            ps.setString(11, verdict);
            try (ResultSet rs = ps.executeQuery()) {
                rs.next();
                return rs.getLong(1);
            }
        }
    }

    /** NEW 알림 한 건. */
    public long alert(String priority, Instant occurredAt, String ruleId, Double probability) throws SQLException {
        return alert(priority, occurredAt, ruleId, probability, "NEW", null, null);
    }

    public long alert(String priority, Instant occurredAt) throws SQLException {
        return alert(priority, occurredAt, "R-002", null);
    }

    /** 그 요원이 담당 요원인 확인(ACK) 알림 한 건. */
    public long ack(String priority, Instant occurredAt, String assignee) throws SQLException {
        return alert(priority, occurredAt, "R-002", null, "ACK", assignee, null);
    }

    /** 그 요원이 판정과 함께 종결한(CLOSED) 알림 한 건. */
    public long closed(String priority, Instant occurredAt, String assignee, String verdict) throws SQLException {
        return alert(priority, occurredAt, "R-002", null, "CLOSED", assignee, verdict);
    }

    /** 시험 준비 — 로그 소스(`source_type`)를 바꾼다. 넣을 때는 cloudtrail이다. */
    public void sourceType(long id, String sourceType) throws SQLException {
        try (Connection c = admin();
             PreparedStatement ps = c.prepareStatement("UPDATE alert.alerts SET source_type = ? WHERE id = ?")) {
            ps.setString(1, sourceType);
            ps.setLong(2, id);
            ps.executeUpdate();
        }
    }

    /** 시험 준비 — 저장 시각(`created_at`)을 바꾼다. 요약의 "최근" 창 밖 알림을 만들 때 쓴다. */
    public void createdAt(long id, Instant at) throws SQLException {
        try (Connection c = admin();
             PreparedStatement ps = c.prepareStatement("UPDATE alert.alerts SET created_at = ? WHERE id = ?")) {
            ps.setTimestamp(1, Timestamp.from(at));
            ps.setLong(2, id);
            ps.executeUpdate();
        }
    }

    /** 시험마다 다른 소문자 16진수 64자. */
    /** 시험 준비로 관리 계정에서 SQL 한 줄을 돌린다(예: 넣은 알림의 상태 바꾸기). */
    public void execute(String sql) throws SQLException {
        try (Connection c = admin()) {
            c.createStatement().execute(sql);
        }
    }

    private static String detectionId() {
        return (UUID.randomUUID().toString() + UUID.randomUUID()).replace("-", "");
    }
}
