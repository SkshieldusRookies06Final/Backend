package com.zerolog.alert.alert;

import com.fasterxml.jackson.annotation.JsonUnwrapped;
import java.time.Instant;
import java.util.List;
import tools.jackson.databind.JsonNode;

/**
 * 상세 응답(G-19 "상세 응답 모양"). 알림 응답 모양의 필드 전부에 `evidence` · `history`를 더한 것이다(ADR-127).
 */
public record AlertDetail(@JsonUnwrapped AlertView alert, Evidence evidence, List<HistoryLine> history) {

    /** 근거를 여는 검색 조건. `group`은 알림의 `group`에서 값이 빈 키를 뺀 것이고, 다 빠지면 빈 객체다. */
    public record Evidence(JsonNode group, String sourceType, Instant from, Instant to) {
    }

    /** 상태 변경 이력 한 줄. 첫 줄(T1)은 `from_status`가 null이다. */
    public record HistoryLine(String fromStatus, String toStatus, String memo, String changedBy, Instant changedAt) {
    }
}
