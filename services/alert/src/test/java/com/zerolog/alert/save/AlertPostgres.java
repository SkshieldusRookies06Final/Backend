package com.zerolog.alert.save;

import java.nio.file.Path;
import java.util.Map;
import org.testcontainers.postgresql.PostgreSQLContainer;
import org.testcontainers.utility.MountableFile;

/**
 * 알림 처리 작업 시험의 PostgreSQL 17. 스키마와 계정은 컴포즈와 같은 초기화 파일(`data/postgres-init`)로 만든다
 * (AlertServiceTestBase와 같다). 계정 비밀번호는 시험용 값이다.
 */
final class AlertPostgres {

    private AlertPostgres() {
    }

    static PostgreSQLContainer create() {
        return new PostgreSQLContainer("postgres:17-alpine")
                .withEnv(Map.of(
                        "AUTH_DB_PASSWORD", "auth_service",
                        "DETECT_DB_PASSWORD", "detect_job",
                        "NIFI_DB_PASSWORD", "nifi_enrich",
                        "ALERT_DB_PASSWORD", "alert_service",
                        "REPORT_DB_PASSWORD", "report_service",
                        "ML_EXPORT_DB_PASSWORD", "ml_export"))
                .withCopyFileToContainer(MountableFile.forHostPath(Path.of("../../data/postgres-init"), 0755),
                        "/docker-entrypoint-initdb.d");
    }
}
