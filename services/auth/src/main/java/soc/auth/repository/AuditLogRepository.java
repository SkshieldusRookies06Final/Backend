package soc.auth.repository;

import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

/** 감사 기록(auth_audit). 한 사건에 한 줄을 남기고 고치거나 지우지 않는다. 비밀번호와 키는 남기지 않는다. */
@Repository
public class AuditLogRepository {

    public enum Event { SIGNUP_OK, SIGNUP_BAD_KEY, SIGNUP_BLOCKED, LOGIN_OK, LOGIN_FAIL }

    private static final int USERNAME_MAX = 64;

    private final JdbcClient db;

    public AuditLogRepository(JdbcClient db) {
        this.db = db;
    }

    public void record(Event event, String username, String clientIp) {
        db.sql("INSERT INTO auth_audit (event, username, client_ip) VALUES (:event, :username, :clientIp)")
                .param("event", event.name())
                .param("username", storable(username))
                .param("clientIp", clientIp)
                .update();
    }

    /**
     * 요청에 있던 아이디는 형식을 보지 않은 값이다. 앞 64자만 남기고, PostgreSQL이 받지 않는 글자
     * (NUL과 짝이 없는 서로게이트)는 뺀다. 빼지 않으면 그런 아이디로 기록을 실패시킬 수 있다.
     */
    static String storable(String username) {
        if (username == null) {
            return null;
        }
        return username.codePoints()
                .filter(c -> c != 0 && !(c >= Character.MIN_SURROGATE && c <= Character.MAX_SURROGATE))
                .limit(USERNAME_MAX)
                .collect(StringBuilder::new, StringBuilder::appendCodePoint, StringBuilder::append)
                .toString();
    }
}
