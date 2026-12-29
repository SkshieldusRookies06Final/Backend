package com.zerolog.alert.save;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ObjectNode;

/** 형식 검사(G07b-T-001 · G-07 명세 "보는 형식"). */
class DetectionCheckTest {

    static final JsonMapper JSON = JsonMapper.builder().build();

    static ObjectNode message() {
        ObjectNode m = JSON.createObjectNode();
        m.put("detection_id", "a".repeat(64));
        m.put("rule_id", "R-002");
        m.put("engine", "simple");
        m.put("source_type", "cloudtrail");
        m.put("priority", "P1");
        m.set("group", JSON.valueToTree(Map.of("cloud_account", "123456789012")));
        m.set("matched_rules", JSON.createArrayNode().add("R-002"));
        m.put("occurred_at", "2026-12-22T01:02:03Z");
        m.put("detected_at", "2026-12-22T01:02:05.123Z");
        return m;
    }

    static DetectionCheck.Result check(ObjectNode m) {
        return DetectionCheck.check(m.toString(), JSON);
    }

    @Test
    void 필수_아홉이_맞으면_통과한다() {
        assertThat(check(message()).ok()).isTrue();
    }

    @Test
    void 더_있는_필드는_무시한다() {
        ObjectNode m = message();
        m.put("http_method", "GET");
        m.put("whatever", 1);
        m.put("response", "block_ip");
        assertThat(check(m).ok()).isTrue();
    }

    @ParameterizedTest
    @ValueSource(strings = {"detection_id", "rule_id", "engine", "source_type", "priority", "group",
            "matched_rules", "occurred_at", "detected_at"})
    void 필수_필드가_빠지면_틀린다(String field) {
        ObjectNode m = message();
        m.remove(field);
        DetectionCheck.Result r = check(m);
        assertThat(r.ok()).isFalse();
        assertThat(r.problem()).contains(field);
    }

    @Test
    void 빈_문자열은_틀린다() {
        ObjectNode m = message();
        m.put("rule_id", " ");
        assertThat(check(m).ok()).isFalse();
    }

    @Test
    void detection_id가_소문자_16진수_64자가_아니면_틀린다() {
        for (String bad : new String[]{"A".repeat(64), "a".repeat(63), "a".repeat(65), "g".repeat(64)}) {
            ObjectNode m = message();
            m.put("detection_id", bad);
            assertThat(check(m).ok()).as(bad).isFalse();
        }
    }

    @Test
    void 허용_값이_아니면_틀린다() {
        for (String[] bad : new String[][]{{"engine", "count"}, {"source_type", "nginx"}, {"priority", "p1"}}) {
            ObjectNode m = message();
            m.put(bad[0], bad[1]);
            assertThat(check(m).ok()).as(bad[0]).isFalse();
        }
    }

    @Test
    void 시각이_ISO_8601이_아니면_틀린다() {
        ObjectNode m = message();
        m.put("occurred_at", "2026-12-22 01:02:03");
        assertThat(check(m).ok()).isFalse();
    }

    @Test
    void group은_객체_matched_rules는_배열이다() {
        ObjectNode m = message();
        m.put("group", "x");
        assertThat(check(m).ok()).isFalse();
        m = message();
        m.set("matched_rules", JSON.createObjectNode());
        assertThat(check(m).ok()).isFalse();
    }

    @Test
    void JSON_객체가_아니면_틀리고_키를_비운다() {
        for (String v : new String[]{"not json", "[1,2]", "\"x\"", null}) {
            DetectionCheck.Result r = DetectionCheck.check(v, JSON);
            assertThat(r.ok()).as(String.valueOf(v)).isFalse();
            assertThat(r.sourceType()).isNull();
        }
    }

    @Test
    void 틀린_메시지라도_source_type을_읽으면_DLQ_키로_쓴다() {
        ObjectNode m = message();
        m.remove("detection_id");
        assertThat(check(m).sourceType()).isEqualTo("cloudtrail");
    }
}
