package soc.report.dto;

import java.time.Instant;
import java.util.List;

/** 저장한 줄. 받은 여덟 칸에 id와 서버가 채운 세 칸을 더한다. */
public record GroundTruthResponse(
    long id,
    Instant startedAt,
    Instant endedAt,
    String tool,
    String purpose,
    String technique,
    String target,
    List<String> expectedRules,
    String sourceDataset,
    String writtenBy,
    Instant writtenAt,
    boolean isLate) {
}