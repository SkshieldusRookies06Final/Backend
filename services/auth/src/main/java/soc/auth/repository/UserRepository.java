package soc.auth.repository;

import java.time.Instant;
import java.time.OffsetDateTime;

import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

/** 사용자 테이블(users). */
@Repository
public class UserRepository {

    private final JdbcClient db;

    public UserRepository(JdbcClient db) {
        this.db = db;
    }

    /** 계정을 만들고 만든 시각을 돌려준다. */
    public Instant insert(String username, String passwordHash) {
        return db.sql("""
                INSERT INTO users (username, password_hash) VALUES (:username, :hash)
                RETURNING created_at
                """)
                .param("username", username).param("hash", passwordHash)
                .query(OffsetDateTime.class).single().toInstant();
    }
}
