package com.zerolog.alert.save;

import java.util.Optional;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

/**
 * 알림 처리 작업 — 탐지 결과 메시지 하나를 다룬다(G-07 명세 "메시지 하나를 다루는 순서").
 *
 * <p>저장 문장을 돌린다. `detection_id`가 이미 있으면 아무것도 쓰지 않고 성공이다 — G07a-T-002.
 * 메시지를 하나씩 차례로 다룬다.
 * 저장이 실패하면 그대로 던진다. 돌아오면 그 메시지는 끝난 것이고(저장 · 중복), 부르는 쪽이 오프셋을 커밋한다.
 */
public class AlertSaveJob {

    private static final Logger log = LoggerFactory.getLogger(AlertSaveJob.class);

    private final AlertSaveStore store;
    private final ObjectMapper json;

    public AlertSaveJob(AlertSaveStore store, ObjectMapper json) {
        this.store = store;
        this.json = json;
    }

    /** 메시지 하나의 끝. */
    public enum Outcome { SAVED, DUPLICATE }

    /**
     * @param where 로그에 남길 위치(토픽-파티션@오프셋)
     * @param value 받은 메시지 값 그대로
     */
    public Outcome handle(String where, String value) {
        JsonNode node = json.readTree(value);
        String detectionId = node.get("detection_id").asString();

        Optional<Long> id = store.save(node);
        if (id.isPresent()) {
            log.info("알림 처리 {} 결과=저장 detection_id={} alert_id={}", where, detectionId, id.get());
            return Outcome.SAVED;
        }
        log.info("알림 처리 {} 결과=중복 detection_id={}", where, detectionId);
        return Outcome.DUPLICATE;
    }
}
