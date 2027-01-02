package com.zerolog.alert.save;

import org.springframework.jdbc.core.JdbcTemplate;

/**
 * ML 서비스가 돌려준 정탐 확률을 그 알림 행에 저장한다(G-07 명세 "알림 테이블의 약속" — 알림 서비스가 쓰는 열).
 * `ml_probability`만 고친다. 상태 · 판정 · 고친 시각(`updated_at`) · 상태 변경 이력은 바꾸지 않는다.
 * DB 계정은 `alert_service`(`UPDATE (…, ml_probability)` 권한 — G-01 10_service_accounts.sh)다.
 */
public class ProbabilityStore {

    static final String SAVE = "UPDATE alerts SET ml_probability = ? WHERE id = ?";

    private final JdbcTemplate jdbc;

    public ProbabilityStore(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    /** @return 고친 행 수(0이면 그 알림이 없다) */
    public int save(long alertId, double probability) {
        return jdbc.update(SAVE, probability, alertId);
    }
}
