package com.zerolog.alert.alert;

import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * 목록의 거르기(G07c-T-003). `status` · `priority`는 여러 번 줄 수 있고 값은 대문자 그대로 비교한다.
 * 쿼리가 없으면 미종결(NEW · ACK) · 위험 등급 셋 다다.
 * 허용 값 밖의 값이나 빈 값이 하나라도 있으면 400 INVALID_PARAM이다(G07d-T-001). 승인 대기(PENDING)는 없다.
 */
public record AlertFilter(Set<String> statuses, Set<String> priorities) {

    static final Set<String> DEFAULT_STATUSES = Set.of("NEW", "ACK");
    static final Set<String> ALL_STATUSES = Set.of("NEW", "ACK", "CLOSED");
    static final Set<String> ALL_PRIORITIES = Set.of("P1", "P2", "P3");

    public static AlertFilter of(String[] statusParams, String[] priorityParams) {
        return new AlertFilter(
                valuesOr("status", statusParams, ALL_STATUSES, DEFAULT_STATUSES),
                valuesOr("priority", priorityParams, ALL_PRIORITIES, ALL_PRIORITIES));
    }

    private static Set<String> valuesOr(String name, String[] params, Set<String> allowed, Set<String> defaults) {
        if (params == null || params.length == 0) {
            return defaults;
        }
        for (String value : params) {
            if (!allowed.contains(value)) {
                throw new InvalidParamException(name + " 값이 허용 값이 아닙니다");
            }
        }
        return new LinkedHashSet<>(List.of(params));
    }
}
