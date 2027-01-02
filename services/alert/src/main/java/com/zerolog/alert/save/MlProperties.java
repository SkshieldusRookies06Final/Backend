package com.zerolog.alert.save;

import java.time.Duration;
import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * 정탐 확률 요청의 설정(G-07 명세 "정탐 확률 요청" · "정해진 값" — G07a-T-004).
 *
 * @param url     `ml_service_url` — ML 서비스의 클러스터 안 주소(G-36: `http://ml-service:8000`). `/predict`를 붙여 부른다
 * @param timeout `ml_predict_timeout_seconds` — 응답을 기다리는 한도(3초). 넘으면 실패이고 다시 시도하지 않는다(ADR-178)
 */
@ConfigurationProperties(prefix = "alert.ml")
public record MlProperties(String url, Duration timeout) {

    public MlProperties {
        if (url == null || url.isBlank()) {
            url = "http://ml-service:8000";
        }
        if (timeout == null) {
            timeout = Duration.ofSeconds(3);
        }
    }
}
