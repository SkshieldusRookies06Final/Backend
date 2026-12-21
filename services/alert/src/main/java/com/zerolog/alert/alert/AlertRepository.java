package com.zerolog.alert.alert;

import com.zerolog.alert.AlertProperties;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.List;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.jdbc.core.namedparam.MapSqlParameterSource;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.stereotype.Repository;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

/**
 * 알림 테이블을 읽는다. DB 계정은 `alert_service`이고 기본 스키마는 `alert`다(ADR-173).
 * 그래서 자기 테이블(`alerts`)은 이름만 적고, 다른 스키마의 `detect.detect_rules`는 스키마 이름을 붙인다.
 * `detect.detect_rules`는 `id` · `name`만 읽는다(응답의 `rule_name` — ADR-152 · ADR-172의 읽기 예외).
 */
@Repository
public class AlertRepository {

    /** 알림 응답 모양에 드는 열. 규칙 행이 없으면 `rule_name`은 `rule_id`다. */
    static final String SELECT_VIEW = """
            SELECT a.id, a.detection_id, a.rule_id, COALESCE(r.name, a.rule_id) AS rule_name,
                   a.engine, a.source_type, a.priority, a.group_key::text AS group_key,
                   a.matched_rules::text AS matched_rules, a.occurred_at, a.detected_at, a.response,
                   a.status, a.verdict, a.assignee_id, a.ml_probability, a.created_at, a.updated_at
              FROM alerts a
              LEFT JOIN detect.detect_rules r ON r.id = a.rule_id
            """;

    private final NamedParameterJdbcTemplate jdbc;
    private final AlertProperties properties;
    private final RowMapper<AlertView> viewMapper;

    public AlertRepository(NamedParameterJdbcTemplate jdbc, AlertProperties properties, ObjectMapper json) {
        this.jdbc = jdbc;
        this.properties = properties;
        this.viewMapper = (rs, row) -> toView(rs, json);
    }

    /**
     * 목록(G07c-T-002 · T-003). 위험 등급(P1 먼저) → 발생 시각 늦은 것 → id 큰 것 순으로 앞 `list-limit`건.
     * 상태 · 위험 등급으로 거르고, NEW · CLOSED는 모두에게, ACK는 담당 요원(`assignee_id`)에게만 준다.
     * `total`도 같은 조건을 적용한 수다.
     */
    public AlertPage findPage(AlertFilter filter, String userId) {
        String where = """
                 WHERE a.status IN (:statuses)
                   AND a.priority IN (:priorities)
                   AND (a.status <> 'ACK' OR a.assignee_id = :userId)
                """;
        MapSqlParameterSource params = new MapSqlParameterSource()
                .addValue("statuses", filter.statuses())
                .addValue("priorities", filter.priorities())
                .addValue("userId", userId)
                .addValue("limit", properties.listLimit());
        Long total = jdbc.queryForObject("SELECT count(*) FROM alerts a" + where, params, Long.class);
        List<AlertView> items = jdbc.query(
                SELECT_VIEW + where + " ORDER BY a.priority, a.occurred_at DESC, a.id DESC LIMIT :limit",
                params, viewMapper);
        return new AlertPage(items, total == null ? 0 : total);
    }

    static AlertView toView(ResultSet rs, ObjectMapper json) throws SQLException {
        Object probability = rs.getObject("ml_probability");
        return new AlertView(
                rs.getLong("id"),
                rs.getString("detection_id"),
                rs.getString("rule_id"),
                rs.getString("rule_name"),
                rs.getString("engine"),
                rs.getString("source_type"),
                rs.getString("priority"),
                readJson(json, rs.getString("group_key")),
                readJson(json, rs.getString("matched_rules")),
                instant(rs, "occurred_at"),
                instant(rs, "detected_at"),
                rs.getString("response"),
                rs.getString("status"),
                rs.getString("verdict"),
                rs.getString("assignee_id"),
                probability == null ? null : ((Number) probability).doubleValue(),
                instant(rs, "created_at"),
                instant(rs, "updated_at"));
    }

    private static JsonNode readJson(ObjectMapper json, String text) {
        return text == null ? null : json.readTree(text);
    }

    private static Instant instant(ResultSet rs, String column) throws SQLException {
        OffsetDateTime value = rs.getObject(column, OffsetDateTime.class);
        return value == null ? null : value.toInstant();
    }
}
