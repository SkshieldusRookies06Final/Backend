package com.zerolog.alert.alert;

import java.util.Map;

/**
 * 요약 응답(G-07 "요약 (`GET /alerts/summary`)").
 * 미종결 · 종결 수는 담당 요원과 상관없이 모두 세고, 0건인 등급 · 상태도 0으로 싣는다.
 * 종결 수는 관제 메인의 종결 목록(SCR-002-21)이 등급 칸에 보인다.
 */
public record AlertSummary(
        Map<String, Long> openByPriority,
        Map<String, Long> openByStatus,
        Map<String, Long> closedByPriority,
        Map<String, Long> recentByPriority,
        int windowMinutes) {
}
