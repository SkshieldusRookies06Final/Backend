package com.zerolog.alert.save;

import java.time.Duration;
import java.util.List;
import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * 알림 처리 작업의 설정(G-07 명세 "알림 처리 작업" · "정해진 값").
 *
 * @param enabled     알림 처리 작업을 켤지. 따로 띄우는 파드 하나에서만 켠다(ADR-176)
 * @param topic       읽는 토픽 — `alerts.new`
 * @param dlqTopic    정규화 후 DLQ — `logs.dlq.post-normalize`(02-2_Topics.md)
 * @param retryDelays 저장 실패 뒤 다시 시도하기 전에 기다리는 시간. 개수가 `alert_save_retry`(3)다 — 1 · 2 · 4초
 */
@ConfigurationProperties(prefix = "alert.save")
public record AlertSaveProperties(boolean enabled, String topic, String dlqTopic, List<Duration> retryDelays) {

    public AlertSaveProperties {
        if (topic == null || topic.isBlank()) {
            topic = "alerts.new";
        }
        if (dlqTopic == null || dlqTopic.isBlank()) {
            dlqTopic = "logs.dlq.post-normalize";
        }
        if (retryDelays == null) {
            retryDelays = List.of(Duration.ofSeconds(1), Duration.ofSeconds(2), Duration.ofSeconds(4));
        }
        retryDelays = List.copyOf(retryDelays);
    }
}
