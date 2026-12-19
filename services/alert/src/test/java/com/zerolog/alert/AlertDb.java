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

    public void rule(String id, String name) throws SQLException {
        try (Connection c = admin();
             PreparedStatement ps = c.prepareStatement("INSERT INTO detect.detect_rules (id, name) VALUES (?, ?)")) {
            ps.setString(1, id);
            ps.setString(2, name);
            ps.executeUpdate();
        }
    }

    /** NEW 알림 한 건을 넣고 id를 돌려준다. */
    public long alert(String priority, Instant occurredAt, String ruleId, Double probability) throws SQLException {
        String group = "{\"src_ip\": \"203.0.113.7\"}";
        String sql = """
                INSERT INTO alert.alerts (detection_id, rule_id, engine, source_type, priority, group_key, matched_rules,
                                    occurred_at, detected_at, ml_probability)
                VALUES (?, ?, 'simple', 'cloudtrail', ?, ?::jsonb, ?::jsonb, ?, ?, ?) RETURNING id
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
            try (ResultSet rs = ps.executeQuery()) {
                rs.next();
                return rs.getLong(1);
            }
        }
    }

    public long alert(String priority, Instant occurredAt) throws SQLException {
        return alert(priority, occurredAt, "R-002", null);
    }

    /** 시험마다 다른 소문자 16진수 64자. */
    private static String detectionId() {
        return (UUID.randomUUID().toString() + UUID.randomUUID()).replace("-", "");
    }
}
