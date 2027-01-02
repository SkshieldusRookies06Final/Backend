package com.zerolog.alert;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * 알림 서비스의 정해진 값.
 *
 * @param listLimit            목록 응답 상한(기본 설계서 공통 기본값 — 100건)
 * @param summaryWindowMinutes 요약의 "최근" 시간 창(`alert_summary_window_minutes` — 60)
 */
@ConfigurationProperties(prefix = "alert")
public record AlertProperties(int listLimit, int summaryWindowMinutes) {

    public AlertProperties {
        if (listLimit <= 0) {
            listLimit = 100;
        }
        if (summaryWindowMinutes <= 0) {
            summaryWindowMinutes = 60;
        }
    }
}
