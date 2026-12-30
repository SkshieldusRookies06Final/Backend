package soc.report.repository;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.List;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.transaction.annotation.Transactional;

import soc.report.dto.GroundTruthRequest;
import soc.report.dto.GroundTruthResponse;

/** 진짜 PostgreSQL에 넣어 본다. REPORT_DB_URL이 없으면 건너뛴다. 넣은 줄은 테스트가 끝나면 되돌린다. */
@SpringBootTest
@Transactional
@EnabledIfEnvironmentVariable(named = "REPORT_DB_URL", matches = ".+")
class GroundTruthRepositoryTest {

    @Autowired
    GroundTruthRepository repository;

    @Autowired
    JdbcClient db;

    @Test
    void returnsStoredRow() {
        Instant endedAt = dbNow().minusSeconds(3);
        GroundTruthResponse saved = repository.insert(row(endedAt), "analyst01");

        assertThat(saved.id()).isPositive();
        assertThat(saved.endedAt()).isEqualTo(endedAt);
        assertThat(saved.expectedRules()).containsExactly("R-002");
        assertThat(saved.sourceDataset()).isNull();
        assertThat(saved.writtenBy()).isEqualTo("analyst01");
        assertThat(saved.writtenAt()).isEqualTo(dbNow());
    }

    @Test
    void lateOnlyAfter600Seconds() {
        assertThat(savedSecondsAfterEnd(599).isLate()).isFalse();
        assertThat(savedSecondsAfterEnd(600).isLate()).isFalse();
        assertThat(savedSecondsAfterEnd(601).isLate()).isTrue();
    }

    private GroundTruthResponse savedSecondsAfterEnd(int seconds) {
        return repository.insert(row(dbNow().minusSeconds(seconds)), "analyst01");
    }

    private static GroundTruthRequest row(Instant endedAt) {
        return new GroundTruthRequest(endedAt.minusSeconds(2), endedAt, "manual", "dev",
                "루트 계정의 MFA를 끈다", "test-target", List.of("R-002"), null);
    }

    /** DB의 지금 시각. 한 트랜잭션 안에서는 늘 같은 값이다. */
    private Instant dbNow() {
        return db.sql("SELECT now()").query(OffsetDateTime.class).single().toInstant();
    }
}