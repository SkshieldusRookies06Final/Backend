package com.zerolog.alert.save;

import java.time.OffsetDateTime;
import java.time.format.DateTimeParseException;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

/**
 * 메시지 하나를 다루는 순서의 1번 — 탐지 결과의 형식을 본다(G07b-T-001 · G-07 명세 "보는 형식").
 * 맞지 않으면 다시 시도하지 않고 정규화 후 DLQ로 간다(`ALERT_INVALID`). 메시지에 더 있는 필드는 무시한다.
 */
public final class DetectionCheck {

    /** 알림 필드 13개 가운데 필수 9개(02-3_Alert.md "필드"). */
    static final List<String> REQUIRED = List.of("detection_id", "rule_id", "engine", "source_type", "priority",
            "group", "matched_rules", "occurred_at", "detected_at");

    private static final List<String> STRINGS = List.of("detection_id", "rule_id", "engine", "source_type",
            "priority", "occurred_at", "detected_at");
    private static final Pattern DETECTION_ID = Pattern.compile("[0-9a-f]{64}");
    private static final Set<String> ENGINES = Set.of("simple", "threshold");
    private static final Set<String> SOURCE_TYPES = Set.of("cloudtrail", "aws_waf", "web");
    private static final Set<String> PRIORITIES = Set.of("P1", "P2", "P3");

    private DetectionCheck() {
    }

    /**
     * 받은 메시지 값을 읽어 형식을 본다.
     *
     * @return 맞으면 {@code problem}이 null이다. 읽지 못했으면 {@code node}도 null이다
     */
    public static Result check(String value, ObjectMapper json) {
        if (value == null) {
            return new Result(null, "값이 없다");
        }
        JsonNode node;
        try {
            node = json.readTree(value);
        } catch (JacksonException e) {
            return new Result(null, "JSON이 아니다");
        }
        if (node == null || !node.isObject()) {
            return new Result(node, "JSON 객체가 아니다");
        }
        for (String field : REQUIRED) {
            JsonNode v = node.get(field);
            if (v == null || v.isNull()) {
                return new Result(node, "필수 필드가 없다: " + field);
            }
        }
        for (String field : STRINGS) {
            JsonNode v = node.get(field);
            if (!v.isString() || v.asString().isBlank()) {
                return new Result(node, "빈 값이거나 문자열이 아니다: " + field);
            }
        }
        if (!DETECTION_ID.matcher(node.get("detection_id").asString()).matches()) {
            return new Result(node, "detection_id가 소문자 16진수 64자가 아니다");
        }
        if (!ENGINES.contains(node.get("engine").asString())) {
            return new Result(node, "engine이 허용 값이 아니다");
        }
        if (!SOURCE_TYPES.contains(node.get("source_type").asString())) {
            return new Result(node, "source_type이 허용 값이 아니다");
        }
        if (!PRIORITIES.contains(node.get("priority").asString())) {
            return new Result(node, "priority가 허용 값이 아니다");
        }
        for (String field : List.of("occurred_at", "detected_at")) {
            try {
                OffsetDateTime.parse(node.get(field).asString());
            } catch (DateTimeParseException e) {
                return new Result(node, field + "가 ISO 8601 시각이 아니다");
            }
        }
        if (!node.get("group").isObject()) {
            return new Result(node, "group이 객체가 아니다");
        }
        if (!node.get("matched_rules").isArray()) {
            return new Result(node, "matched_rules가 배열이 아니다");
        }
        // response는 필수가 아니다. 있으면 문자열(권장 대응의 이름)이어야 그대로 담을 수 있다
        JsonNode response = node.get("response");
        if (response != null && !response.isNull() && !response.isString()) {
            return new Result(node, "response가 문자열이 아니다");
        }
        return new Result(node, null);
    }

    /**
     * @param node    읽은 JSON. 읽지 못했으면 null
     * @param problem 맞지 않는 까닭. 맞으면 null
     */
    public record Result(JsonNode node, String problem) {

        public boolean ok() {
            return problem == null;
        }

        /** DLQ의 키 — 메시지의 `source_type`. 읽지 못했으면 비운다(null). */
        public String sourceType() {
            if (node == null || !node.isObject()) {
                return null;
            }
            JsonNode v = node.get("source_type");
            return v != null && v.isString() && !v.asString().isBlank() ? v.asString() : null;
        }
    }
}
