package com.zerolog.alert.alert;

import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * 목록의 거르기(G07c-T-003). `status` · `priority` · `source_type`은 여러 번 줄 수 있고 값은 적힌 그대로(대 · 소문자 구분) 비교한다.
 * 쿼리가 없으면 미종결(NEW · ACK) · 위험 등급 셋 다 · 로그 소스 셋 다다.
 * 허용 값 밖의 값을 400으로 거절하는 것은 G07d-T-001이 더한다.
 */
public record AlertFilter(Set<String> statuses, Set<String> priorities, Set<String> sourceTypes) {

    static final Set<String> DEFAULT_STATUSES = Set.of("NEW", "ACK");
    static final Set<String> ALL_PRIORITIES = Set.of("P1", "P2", "P3");
    /** 로그 소스(G-07 결정 32). 없으면 셋 다. */
    static final Set<String> ALL_SOURCE_TYPES = Set.of("cloudtrail", "aws_waf", "web");

    public static AlertFilter of(String[] statusParams, String[] priorityParams, String[] sourceTypeParams) {
        return new AlertFilter(
                valuesOr(statusParams, DEFAULT_STATUSES),
                valuesOr(priorityParams, ALL_PRIORITIES),
                valuesOr(sourceTypeParams, ALL_SOURCE_TYPES));
    }

    private static Set<String> valuesOr(String[] params, Set<String> defaults) {
        if (params == null || params.length == 0) {
            return defaults;
        }
        return new LinkedHashSet<>(List.of(params));
    }
}
