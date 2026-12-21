package soc.auth.repository;

import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.Optional;

import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

/** 사용자 테이블(users). */
@Repository
public class UserRepository {

    private final JdbcClient db;

    public UserRepository(JdbcClient db) {
        this.db = db;
    }

    /**
     * 계정을 만들고 만든 시각을 돌려준다. 이미 있는 아이디면 비어 있다.
     * 먼저 있는지 묻지 않고 고유 제약에 맡긴다. 그래야 같은 아이디가 동시에 와도 하나만 만든다.
     */
    public Optional<Instant> insert(String username, String passwordHash) {
        return db.sql("""
                INSERT INTO users (username, password_hash) VALUES (:username, :hash)
                ON CONFLICT (username) DO NOTHING
                RETURNING created_at
                """)
                .param("username", username).param("hash", passwordHash)
                .query(OffsetDateTime.class).optional().map(OffsetDateTime::toInstant);
    }
}
