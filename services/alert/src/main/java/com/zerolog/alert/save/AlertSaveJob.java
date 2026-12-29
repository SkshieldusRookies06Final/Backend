package com.zerolog.alert.save;

import java.time.Duration;
import java.util.List;
import java.util.Optional;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.dao.DataAccessException;
import tools.jackson.databind.ObjectMapper;

/**
 * 알림 처리 작업 — 탐지 결과 메시지 하나를 다룬다(G-07 명세 "메시지 하나를 다루는 순서").
 *
 * <ol>
 *   <li>형식을 본다. 맞지 않으면 다시 시도하지 않고 DLQ(`ALERT_INVALID`) — G07b-T-001</li>
 *   <li>저장 문장을 돌린다. `detection_id`가 이미 있으면 아무것도 쓰지 않고 성공 — G07a-T-002</li>
 *   <li>실패하면 1 · 2 · 4초 뒤에 다시 돌린다(`alert_save_retry`) — G07b-T-002</li>
 *   <li>다시 시도도 모두 실패하면 DLQ(`ALERT_SAVE_FAILED`) — G07b-T-002</li>
 *   <li>새 알림을 만들었고 `engine`이 simple이면 정탐 확률을 요청한다. 응답을 기다리지 않는다 — G07a-T-004(ADR-177 · ADR-178)</li>
 * </ol>
 *
 * <p>이 클래스는 메시지를 하나씩 차례로 다룬다.
 * 돌아오면 그 메시지는 끝난 것이고(저장 · 중복 · DLQ), 부르는 쪽이 오프셋을 커밋한다.
 * DLQ로 보내지 못하면 {@link DlqSender.DlqSendException}을 던진다 — 오프셋을 커밋하지 않고 그 메시지부터 다시 읽는다.
 */
public class AlertSaveJob {

    static final String ALERT_INVALID = "ALERT_INVALID";
    static final String ALERT_SAVE_FAILED = "ALERT_SAVE_FAILED";
    /** 정탐 확률을 요청하는 엔진. 건수를 세는 규칙(threshold)의 알림은 요청하지 않는다(ADR-168). */
    static final String ENGINE_SIMPLE = "simple";

    private static final Logger log = LoggerFactory.getLogger(AlertSaveJob.class);

    private final AlertSaveStore store;
    private final DlqSender dlq;
    private final ObjectMapper json;
    private final List<Duration> retryDelays;
    private final Sleeper sleeper;
    private final ProbabilityRequester probability;

    public AlertSaveJob(AlertSaveStore store, DlqSender dlq, ObjectMapper json, List<Duration> retryDelays,
                        Sleeper sleeper, ProbabilityRequester probability) {
        this.store = store;
        this.dlq = dlq;
        this.json = json;
        this.retryDelays = List.copyOf(retryDelays);
        this.sleeper = sleeper;
        this.probability = probability;
    }

    /** 정탐 확률을 요청하지 않는다(1~4번만 보는 단위 시험용). */
    public AlertSaveJob(AlertSaveStore store, DlqSender dlq, ObjectMapper json, List<Duration> retryDelays,
                        Sleeper sleeper) {
        this(store, dlq, json, retryDelays, sleeper, ProbabilityRequester.NONE);
    }

    /** 메시지 하나의 끝. */
    public enum Outcome { SAVED, DUPLICATE, INVALID, SAVE_FAILED }

    /**
     * @param where 로그에 남길 위치(토픽-파티션@오프셋)
     * @param value 받은 메시지 값 그대로
     */
    public Outcome handle(String where, String value) {
        DetectionCheck.Result checked = DetectionCheck.check(value, json);
        if (!checked.ok()) {
            log.error("알림 저장 DLQ {} — {} · {}", where, ALERT_INVALID, checked.problem());
            dlq.send(checked.sourceType(), value, ALERT_INVALID);
            log.info("알림 처리 {} 결과=DLQ({})", where, ALERT_INVALID);
            return Outcome.INVALID;
        }
        String detectionId = checked.node().get("detection_id").asString();

        DataAccessException last = null;
        for (int attempt = 0; attempt <= retryDelays.size(); attempt++) {
            if (attempt > 0) {
                Duration delay = retryDelays.get(attempt - 1);
                log.warn("알림 저장 실패 {} detection_id={} — {}초 뒤 다시 시도({}/{}): {}", where, detectionId,
                        delay.toSeconds(), attempt, retryDelays.size(), last.getMostSpecificCause().getMessage());
                sleeper.sleep(delay);
            }
            try {
                Optional<Long> id = store.save(checked.node());
                if (id.isPresent()) {
                    log.info("알림 처리 {} 결과=저장 detection_id={} alert_id={}", where, detectionId, id.get());
                    requestProbability(id.get(), checked, value);
                    return Outcome.SAVED;
                }
                log.info("알림 처리 {} 결과=중복 detection_id={}", where, detectionId);
                return Outcome.DUPLICATE;
            } catch (DataAccessException e) {
                last = e;
            }
        }
        log.error("알림 저장 DLQ {} detection_id={} — {} · {}번 다시 시도해도 실패: {}", where, detectionId,
                ALERT_SAVE_FAILED, retryDelays.size(), last.getMostSpecificCause().getMessage());
        dlq.send(checked.sourceType(), value, ALERT_SAVE_FAILED);
        log.info("알림 처리 {} 결과=DLQ({}) detection_id={}", where, ALERT_SAVE_FAILED, detectionId);
        return Outcome.SAVE_FAILED;
    }

    /** 5번 — 새 알림이고 한 건 규칙(simple)이면 요청한다. 무엇이 실패해도 저장 결과는 바뀌지 않는다. */
    private void requestProbability(long alertId, DetectionCheck.Result checked, String value) {
        if (!ENGINE_SIMPLE.equals(checked.node().get("engine").asString())) {
            return;
        }
        try {
            probability.request(alertId, value);
        } catch (RuntimeException e) {
            log.warn("정탐 확률 요청 실패 alert_id={} — {}", alertId, e.toString());
        }
    }

    /** 다시 시도 사이를 기다린다. 단위 시험은 기다리지 않는 것으로 바꾼다. */
    @FunctionalInterface
    public interface Sleeper {
        void sleep(Duration d);

        Sleeper REAL = d -> {
            try {
                Thread.sleep(d);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new IllegalStateException("다시 시도를 기다리다 멈췄다", e);
            }
        };
    }
}
