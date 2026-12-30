package com.zerolog.alert.alert;

import com.zerolog.alert.AlertProperties;
import com.zerolog.alert.alert.AlertDetail.Evidence;
import com.zerolog.alert.alert.AlertDetail.HistoryLine;
import java.time.Duration;
import java.time.OffsetDateTime;
import java.util.List;
import java.util.Optional;
import org.springframework.jdbc.core.namedparam.MapSqlParameterSource;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.stereotype.Repository;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.ObjectNode;

/** 알림 하나와 그 근거 조건 · 상태 변경 이력을 읽는다(G19a-T-001). 읽기만 하고 아무것도 바꾸지 않는다. */
@Repository
public class AlertDetailRepository {

    private final NamedParameterJdbcTemplate jdbc;
    private final ObjectMapper json;
    private final Duration evidenceWindow;

    public AlertDetailRepository(NamedParameterJdbcTemplate jdbc, ObjectMapper json, AlertProperties properties) {
        this.jdbc = jdbc;
        this.json = json;
        this.evidenceWindow = Duration.ofMinutes(properties.evidenceWindowMinutes());
    }

    /**
     * 그 요원이 볼 수 있는 알림 하나. NEW · CLOSED는 누구에게나, ACK는 담당 요원에게만 준다(ADR-118 ④).
     * 없는 번호이거나 볼 수 없는 알림이면 비어 있다.
     */
    public Optional<AlertDetail> find(long id, String userId) {
        List<AlertView> found = jdbc.query(
                AlertRepository.SELECT_VIEW + " WHERE a.id = :id AND (a.status <> 'ACK' OR a.assignee_id = :userId)",
                new MapSqlParameterSource().addValue("id", id).addValue("userId", userId),
                (rs, row) -> AlertRepository.toView(rs, json));
        return found.stream().findFirst().map(alert -> new AlertDetail(alert, evidence(alert), history(id)));
    }

    private Evidence evidence(AlertView alert) {
        return new Evidence(
                withoutBlankValues(alert.group()),
                alert.sourceType(),
                alert.occurredAt().minus(evidenceWindow),
                alert.occurredAt().plus(evidenceWindow));
    }

    /** null · 빈 문자열 · 공백뿐인 글은 뺀다. 이벤트 검색(G-08)이 빈 값 조건을 400으로 거절한다. */
    private ObjectNode withoutBlankValues(JsonNode group) {
        ObjectNode kept = json.createObjectNode();
        group.properties().forEach(entry -> {
            JsonNode value = entry.getValue();
            boolean blank = value.isNull() || (value.isString() && value.asString().isBlank());
            if (!blank) {
                kept.set(entry.getKey(), value);
            }
        });
        return kept;
    }

    /** 이른 것부터. 시각이 같으면 먼저 쓴 줄이 먼저다. */
    private List<HistoryLine> history(long alertId) {
        return jdbc.query("""
                SELECT from_status, to_status, memo, changed_by, changed_at
                  FROM alert_history
                 WHERE alert_id = :alertId
                 ORDER BY changed_at, id
                """, new MapSqlParameterSource("alertId", alertId),
                (rs, row) -> new HistoryLine(
                        rs.getString("from_status"),
                        rs.getString("to_status"),
                        rs.getString("memo"),
                        rs.getString("changed_by"),
                        rs.getObject("changed_at", OffsetDateTime.class).toInstant()));
    }
}
