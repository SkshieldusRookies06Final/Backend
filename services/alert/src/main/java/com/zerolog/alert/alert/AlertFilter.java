package com.zerolog.alert.alert;

import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * 목록의 거르기(G07c-T-003). `status` · `priority`는 여러 번 줄 수 있고 값은 대문자 그대로 비교한다.
 * 쿼리가 없으면 미종결(NEW · ACK) · 위험 등급 셋 다다.
 * 허용 값 밖의 값을 400으로 거절하는 것은 G07d-T-001이 더한다.
 */
public record AlertFilter(Set<String> statuses, Set<String> priorities) {

    static final Set<String> DEFAULT_STATUSES = Set.of("NEW", "ACK");
    static final Set<String> ALL_PRIORITIES = Set.of("P1", "P2", "P3");

    public static AlertFilter of(String[] statusParams, String[] priorityParams) {
        return new AlertFilter(
                valuesOr(statusParams, DEFAULT_STATUSES),
                valuesOr(priorityParams, ALL_PRIORITIES));
    }

    private static Set<String> valuesOr(String[] params, Set<String> defaults) {
        if (params == null || params.length == 0) {
            return defaults;
        }
        return new LinkedHashSet<>(List.of(params));
    }
}
