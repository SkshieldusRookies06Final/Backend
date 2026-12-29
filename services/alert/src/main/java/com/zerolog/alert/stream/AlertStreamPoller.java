package com.zerolog.alert.stream;

import com.zerolog.alert.alert.AlertRepository;
import com.zerolog.alert.alert.AlertView;
import java.util.List;
import java.util.concurrent.TimeUnit;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.dao.DataAccessException;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

/**
 * 새 알림을 찾아 스트림에 보낸다(G07e-T-001).
 * 커서(마지막으로 본 번호)보다 큰 알림만 보내므로, 바뀐 알림은 다시 보내지 않는다.
 * 알림 처리 작업(alert.save.enabled=true)의 파드는 저장만 하므로 거기서는 띄우지 않는다.
 */
@Component
@ConditionalOnProperty(prefix = "alert.save", name = "enabled", havingValue = "false", matchIfMissing = true)
public class AlertStreamPoller {

    private static final Logger log = LoggerFactory.getLogger(AlertStreamPoller.class);
    static final int BATCH = 500; // 한 주기에 읽는 최대 건수

    private final AlertRepository alerts;
    private final AlertStreamHub hub;
    private Long cursor; // 아직 못 정했으면 null

    public AlertStreamPoller(AlertRepository alerts, AlertStreamHub hub) {
        this.alerts = alerts;
        this.hub = hub;
    }

    /** 1초마다: 처음엔 max(id)로 커서를 정하고, 그 뒤엔 커서 뒤의 알림을 번호 순으로 보낸다. */
    @Scheduled(fixedDelayString = "${alert.stream-poll-seconds:1}", timeUnit = TimeUnit.SECONDS)
    public synchronized void poll() {
        try {
            if (cursor == null) {
                cursor = alerts.maxId(); // 지금 있는 알림은 목록으로 보이므로 보내지 않는다
                return;
            }
            List<AlertView> fresh = alerts.findAfter(cursor, BATCH);
            for (AlertView alert : fresh) {
                hub.broadcast(alert);
                cursor = alert.id();
            }
        } catch (DataAccessException e) {
            // 커서는 그대로 — 다음 주기에 같은 곳부터 다시 읽는다. 연결은 끊지 않는다.
            log.warn("스트림: PostgreSQL에 닿지 못해 다음 주기에 다시 읽는다 — {}", e.getMessage());
        }
    }

    /** 15초마다 ping. DB와 상관없이 돈다. */
    @Scheduled(fixedRateString = "${alert.stream-heartbeat-seconds:15}",
            initialDelayString = "${alert.stream-heartbeat-seconds:15}", timeUnit = TimeUnit.SECONDS)
    public void heartbeat() {
        hub.ping();
    }

    /** 시험용 */
    synchronized void resetCursor() {
        cursor = null;
    }

    /** 시험용 */
    synchronized Long cursor() {
        return cursor;
    }
}
