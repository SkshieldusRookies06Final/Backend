package com.zerolog.alert.alert;

import java.util.Optional;
import org.springframework.jdbc.core.namedparam.MapSqlParameterSource;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/** 알림의 상태를 바꾼다(G19b-T-001). 상태와 상태 변경 이력 한 줄은 한 트랜잭션이다. */
@Service
public class AlertStatusService {

    private final NamedParameterJdbcTemplate jdbc;
    private final AlertDetailRepository details;

    public AlertStatusService(NamedParameterJdbcTemplate jdbc, AlertDetailRepository details) {
        this.jdbc = jdbc;
        this.details = details;
    }

    /**
     * 확인(NEW → ACK). 요청한 요원이 담당 요원이 되고, 바뀐 뒤의 상세를 돌려준다. 없는 번호면 비어 있다.
     * 먼저 읽어 보고 쓰지 않는다 — 조건 붙은 UPDATE 하나라 여럿이 같이 눌러도 한 명만 1행을 바꾼다(ADR-119).
     *
     * @throws InvalidTransitionException 알림이 있지만 NEW가 아니다. 아무것도 바뀌지 않는다
     */
    @Transactional
    public Optional<AlertDetail> acknowledge(long id, String userId) {
        MapSqlParameterSource params = new MapSqlParameterSource().addValue("id", id).addValue("userId", userId);
        int changed = jdbc.update("""
                UPDATE alerts SET status = 'ACK', assignee_id = :userId, updated_at = now()
                 WHERE id = :id AND status = 'NEW'
                """, params);
        if (changed == 0) {
            if (exists(params)) {
                throw new InvalidTransitionException();
            }
            return Optional.empty();
        }
        jdbc.update("""
                INSERT INTO alert_history (alert_id, from_status, to_status, changed_by)
                VALUES (:id, 'NEW', 'ACK', :userId)
                """, params);
        return details.find(id, userId);
    }

    private boolean exists(MapSqlParameterSource params) {
        return Boolean.TRUE.equals(
                jdbc.queryForObject("SELECT EXISTS (SELECT 1 FROM alerts WHERE id = :id)", params, Boolean.class));
    }

    /** 전이표에 없는 상태 변경이다. 409 INVALID_TRANSITION이 된다. */
    public static class InvalidTransitionException extends RuntimeException {
    }
}
