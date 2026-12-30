package soc.report.repository;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.List;

import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

import soc.report.dto.GroundTruthRequest;
import soc.report.dto.GroundTruthResponse;

/** 검증 데이터(report.ground_truth). 한 줄을 적기만 하고 고치거나 지우지 않는다. */
@Repository
public class GroundTruthRepository {

    /** gt_late_entry_seconds. 끝난 뒤 이 초를 넘겨 적으면 지연 기록이다(RQ-27). */
    private static final int LATE_ENTRY_SECONDS = 600;

    private static final String INSERT = """
            INSERT INTO report.ground_truth
                   (started_at, ended_at, tool, purpose, technique, target,
                    expected_rules, source_dataset, written_by, written_at, is_late)
            VALUES (:startedAt, :endedAt, :tool, :purpose, :technique, :target,
                    :expectedRules, :sourceDataset, :writtenBy, now(),
                    now() - :endedAt > make_interval(secs => :lateSeconds))
            RETURNING *
            """;

    private final JdbcClient db;

    public GroundTruthRepository(JdbcClient db) {
        this.db = db;
    }

    public GroundTruthResponse insert(GroundTruthRequest row, String writtenBy) {
        return db.sql(INSERT)
                .param("startedAt", toDb(row.startedAt()))
                .param("endedAt", toDb(row.endedAt()))
                .param("tool", row.tool())
                .param("purpose", row.purpose())
                .param("technique", row.technique())
                .param("target", row.target())
                .param("expectedRules", row.expectedRules().toArray(String[]::new))
                .param("sourceDataset", row.sourceDataset())
                .param("writtenBy", writtenBy)
                .param("lateSeconds", LATE_ENTRY_SECONDS)
                .query(GroundTruthRepository::toResponse)
                .single();
    }

    private static GroundTruthResponse toResponse(ResultSet rs, int rowNum) throws SQLException {
        return new GroundTruthResponse(
                rs.getLong("id"),
                fromDb(rs, "started_at"),
                fromDb(rs, "ended_at"),
                rs.getString("tool"),
                rs.getString("purpose"),
                rs.getString("technique"),
                rs.getString("target"),
                List.of((String[]) rs.getArray("expected_rules").getArray()),
                rs.getString("source_dataset"),
                rs.getString("written_by"),
                fromDb(rs, "written_at"),
                rs.getBoolean("is_late"));
    }

    private static OffsetDateTime toDb(Instant time) {
        return time.atOffset(ZoneOffset.UTC);
    }

    private static Instant fromDb(ResultSet rs, String column) throws SQLException {
        return rs.getObject(column, OffsetDateTime.class).toInstant();
    }
}