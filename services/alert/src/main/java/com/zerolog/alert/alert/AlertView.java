package com.zerolog.alert.alert;

import java.time.Instant;
import tools.jackson.databind.JsonNode;

/**
 * 알림 응답 모양(02-3_Alert.md "알림 응답 모양"). 목록 · 스트림 · 상세가 같이 쓴다.
 * 필드 이름은 snake_case로 나간다(application.yml). 비어 있는 값은 빼지 않고 null로 싣는다.
 * `group`은 테이블의 `group_key`, `rule_name`은 `detect_rules.name`(없으면 `rule_id`)이다(ADR-152).
 */
public record AlertView(
        long id,
        String detectionId,
        String ruleId,
        String ruleName,
        String engine,
        String sourceType,
        String priority,
        JsonNode group,
        JsonNode matchedRules,
        Instant occurredAt,
        Instant detectedAt,
        String response,
        String status,
        String verdict,
        String assigneeId,
        Double mlProbability,
        Instant createdAt,
        Instant updatedAt) {
}
