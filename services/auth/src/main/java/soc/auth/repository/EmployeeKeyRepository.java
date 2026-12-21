package soc.auth.repository;

import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

/** 사원인증키의 해시(employee_key). 행은 늘 하나다. */
@Repository
public class EmployeeKeyRepository {

    private final JdbcClient db;

    public EmployeeKeyRepository(JdbcClient db) {
        this.db = db;
    }

    /** 없으면 넣고 다르면 바꾼다. 같으면 아무것도 하지 않는다. */
    public void save(String hash) {
        db.sql("""
                INSERT INTO employee_key AS k (id, key_hash) VALUES (1, :hash)
                ON CONFLICT (id) DO UPDATE SET key_hash = excluded.key_hash, updated_at = now()
                WHERE k.key_hash <> excluded.key_hash
                """).param("hash", hash).update();
    }

    public String findHash() {
        return db.sql("SELECT key_hash FROM employee_key").query(String.class).single();
    }
}
