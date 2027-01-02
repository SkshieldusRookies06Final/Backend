package com.zerolog.alert.save;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * 알림 처리 작업의 설정(G-07 명세 "알림 처리 작업" · "정해진 값").
 *
 * @param enabled 알림 처리 작업을 켤지. 따로 띄우는 파드 하나에서만 켠다(ADR-176)
 * @param topic   읽는 토픽 — `alerts.new`
 */
@ConfigurationProperties(prefix = "alert.save")
public record AlertSaveProperties(boolean enabled, String topic) {

    public AlertSaveProperties {
        if (topic == null || topic.isBlank()) {
            topic = "alerts.new";
        }
    }
}
