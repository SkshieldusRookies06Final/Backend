package soc.report.dto;

import java.time.Instant;
import java.util.List;

public record GroundTruthRequest(
        Instant startedAt,
        Instant endedAt,
        String tool,
        String purpose,
        String technique,
        String target,
        List<String> expectedRules,
        String sourceDataset) {

    public GroundTruthRequest {
        if (!"replay".equals(tool) && "".equals(sourceDataset)) {
            sourceDataset = null;
        }
    }
}