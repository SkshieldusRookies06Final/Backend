package com.zerolog.alert;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.ConfigurationPropertiesScan;

/**
 * 알림 서비스 — PostgreSQL의 알림을 읽어 화면에 준다. 토픽은 읽지 않는다(기본 설계서 "토픽으로만 잇는다").
 */
@SpringBootApplication
@ConfigurationPropertiesScan
public class AlertApplication {

    public static void main(String[] args) {
        SpringApplication.run(AlertApplication.class, args);
    }
}
