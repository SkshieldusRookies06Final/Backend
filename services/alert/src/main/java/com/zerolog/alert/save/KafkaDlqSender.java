package com.zerolog.alert.save;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import org.springframework.kafka.core.KafkaTemplate;
import tools.jackson.databind.ObjectMapper;

/** KafkaTemplate으로 정규화 후 DLQ에 쓴다. `acks=all`의 확인을 받은 뒤에야 돌아온다. */
public class KafkaDlqSender implements DlqSender {

    static final String STAGE = "alert_save";
    private static final long WAIT_SECONDS = 20;

    private final KafkaTemplate<String, String> kafka;
    private final ObjectMapper json;
    private final String topic;

    public KafkaDlqSender(KafkaTemplate<String, String> kafka, ObjectMapper json, String topic) {
        this.kafka = kafka;
        this.json = json;
        this.topic = topic;
    }

    @Override
    public void send(String key, String original, String reason) {
        Map<String, String> value = new LinkedHashMap<>();
        value.put("stage", STAGE);
        value.put("reason", reason);
        value.put("original", original == null ? "" : original);  // original은 풀지 않고 문자열로 넣는다
        try {
            kafka.send(topic, key, json.writeValueAsString(value)).get(WAIT_SECONDS, TimeUnit.SECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new DlqSendException("DLQ로 보내다 멈췄다", e);
        } catch (ExecutionException | TimeoutException | RuntimeException e) {
            throw new DlqSendException("DLQ로 보내지 못했다", e);
        }
    }
}
