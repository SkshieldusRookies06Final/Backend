package com.zerolog.alert.alert;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * 알림 서비스의 화면용 API. 게이트웨이가 `/api`를 떼고 보내므로 경로는 `/alerts`로 시작한다.
 * `X-User-Id` 확인은 앞의 UserIdFilter가 한다.
 */
@RestController
public class AlertController {

    private final AlertRepository alerts;

    public AlertController(AlertRepository alerts) {
        this.alerts = alerts;
    }

    /** 알림 목록(G07c-T-002). */
    @GetMapping("/alerts")
    public AlertPage list() {
        return alerts.findPage();
    }
}
