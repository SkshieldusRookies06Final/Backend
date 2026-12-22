package com.zerolog.alert;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.ConfigurationPropertiesScan;
import org.springframework.scheduling.annotation.EnableScheduling;

/**
 * 알림 서비스 — PostgreSQL의 알림을 읽어 화면에 주고, 확인 · 종결을 쓴다.
 * 목록 · 요약 · 스트림은 PostgreSQL에서만 읽는다. 이 서비스에서 토픽(`alerts.new`)을 읽는 것은
 * 따로 띄우는 알림 처리 작업(G-07a) 하나다(ADR-176).
 * 스트림은 주기 작업(@Scheduled)으로 새 알림을 찾는다(G07e-T-001).
 */
@SpringBootApplication
@EnableScheduling
@ConfigurationPropertiesScan
public class AlertApplication {

    public static void main(String[] args) {
        SpringApplication.run(AlertApplication.class, args);
    }
}
