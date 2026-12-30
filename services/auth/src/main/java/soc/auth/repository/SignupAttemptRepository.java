package soc.auth.repository;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

/**
 * 가입 시도 제한(TH-1). 같은 주소에서 키를 연달아 틀리면 정해진 시간 동안 그 주소의 가입을 받지 않는다.
 *
 * <p>횟수를 메모리가 아니라 PostgreSQL에 둔다. 서비스를 다시 띄우거나 파드가 여럿이어도 같은 횟수를 센다.
 */
@Repository
public class SignupAttemptRepository {

    private final JdbcClient db;
    private final int failLimit;
    private final int blockMinutes;

    public SignupAttemptRepository(JdbcClient db, @Value("${auth.signup-fail-limit}") int failLimit,
            @Value("${auth.signup-block-minutes}") int blockMinutes) {
        this.db = db;
        this.failLimit = failLimit;
        this.blockMinutes = blockMinutes;
    }

    /** 지금 막혀 있는가. 막힘이 끝났으면 횟수를 0으로 되돌린다. */
    public boolean isBlocked(String clientIp) {
        db.sql("""
                UPDATE signup_attempts SET fail_count = 0, blocked_until = NULL
                WHERE client_ip = :ip AND blocked_until <= now()
                """).param("ip", clientIp).update();
        return db.sql("SELECT EXISTS (SELECT 1 FROM signup_attempts WHERE client_ip = :ip AND blocked_until > now())")
                .param("ip", clientIp).query(Boolean.class).single();
    }

    /** 틀린 횟수를 하나 늘리고, 한도에 이르면 막는다. SQL 하나로 세므로 동시에 와도 빠뜨리지 않는다. */
    public void recordFailure(String clientIp) {
        db.sql("""
                INSERT INTO signup_attempts AS a (client_ip, fail_count, last_failed_at) VALUES (:ip, 1, now())
                ON CONFLICT (client_ip) DO UPDATE SET
                  fail_count = a.fail_count + 1,
                  last_failed_at = now(),
                  blocked_until = CASE WHEN a.fail_count + 1 >= :limit
                                       THEN now() + make_interval(mins => :minutes) END
                """)
                .param("ip", clientIp).param("limit", failLimit).param("minutes", blockMinutes)
                .update();
    }

    /** 가입에 성공하면 0으로 되돌린다. */
    public void reset(String clientIp) {
        db.sql("UPDATE signup_attempts SET fail_count = 0, blocked_until = NULL WHERE client_ip = :ip")
                .param("ip", clientIp).update();
    }
}
