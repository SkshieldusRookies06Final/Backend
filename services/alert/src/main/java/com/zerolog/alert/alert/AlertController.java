package com.zerolog.alert.alert;

import com.zerolog.alert.web.UserIdFilter;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestAttribute;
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

    /**
     * 알림 목록(G07c-T-002 · T-003). `status` · `priority`로 거르고, ACK는 요청한 요원이 담당인 것만 준다.
     * 모르는 쿼리는 무시한다.
     */
    @GetMapping("/alerts")
    public AlertPage list(HttpServletRequest request,
                          @RequestAttribute(UserIdFilter.ATTRIBUTE) String userId) {
        AlertFilter filter = AlertFilter.of(
                request.getParameterValues("status"),
                request.getParameterValues("priority"),
                request.getParameterValues("source_type"));
        return alerts.findPage(filter, userId);
    }

    /** 요약(G07c-T-004). 쿼리는 없다. */
    @GetMapping("/alerts/summary")
    public AlertSummary summary() {
        return alerts.summary();
    }
}
