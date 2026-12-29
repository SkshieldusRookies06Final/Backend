package com.zerolog.alert.save;

import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import org.apache.kafka.clients.consumer.ConsumerRecord;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.kafka.annotation.KafkaListener;
import org.springframework.kafka.core.KafkaTemplate;
import org.springframework.kafka.listener.CommonErrorHandler;
import org.springframework.kafka.listener.DefaultErrorHandler;
import org.springframework.kafka.support.Acknowledgment;
import org.springframework.util.backoff.FixedBackOff;
import tools.jackson.databind.ObjectMapper;

/**
 * 알림 처리 작업을 켠다(`alert.save.enabled=true` — ADR-176). 목록 · 요약 · 스트림 파드에서는 이 설정이 없다.
 *
 * <p>읽은 위치(G07b-T-003): 소비자 그룹 `alert-save`의 오프셋이다. 체크포인트 파일은 두지 않는다.
 * 메시지 하나를 끝낸 뒤(저장 · 중복 · DLQ)에만 그 오프셋을 커밋한다(`ack-mode: manual_immediate`).
 * 다시 뜨면 커밋한 다음 메시지부터 읽는다. 마지막 메시지를 다시 읽어도 `detection_id`로 한 번만 저장된다.
 */
@Configuration(proxyBeanMethods = false)
@ConditionalOnProperty(prefix = "alert.save", name = "enabled", havingValue = "true")
public class AlertSaveConfig {

    @Bean
    AlertSaveJob alertSaveJob(JdbcTemplate jdbc, KafkaTemplate<String, String> kafka, ObjectMapper json,
                              AlertSaveProperties properties, MlProbabilityClient probability) {
        DlqSender dlq = new KafkaDlqSender(kafka, json, properties.dlqTopic());
        return new AlertSaveJob(new AlertSaveStore(jdbc), dlq, json, properties.retryDelays(),
                AlertSaveJob.Sleeper.REAL, probability);
    }

    /**
     * 정탐 확률 응답을 받아 저장하는 스레드 하나(G07a-T-004). 리스너 스레드와 따로 돌아 응답을 기다리지 않는다.
     * 저장은 같은 연결 풀(크기 1)을 쓰므로 알림 저장과 동시에 쓰지 않고 차례를 기다린다.
     */
    @Bean(destroyMethod = "shutdown")
    ExecutorService mlProbabilityExecutor() {
        return Executors.newSingleThreadExecutor(r -> {
            Thread t = new Thread(r, "ml-probability");
            t.setDaemon(true);
            return t;
        });
    }

    @Bean
    MlProbabilityClient mlProbabilityClient(MlProperties ml, ExecutorService mlProbabilityExecutor,
                                            ObjectMapper json, JdbcTemplate jdbc) {
        ProbabilityStore store = new ProbabilityStore(jdbc);
        return new MlProbabilityClient(ml.url(), ml.timeout(), mlProbabilityExecutor, json, store::save);
    }

    /**
     * DLQ로 보내지 못해 리스너가 던지면, 오프셋을 커밋하지 않은 채 그 메시지로 되돌아가 1초 뒤에 다시 다룬다.
     * 횟수 제한이 없다 — 기본 오류 처리기처럼 몇 번 뒤 건너뛰고 커밋하면 그 탐지 결과를 잃는다.
     */
    @Bean
    CommonErrorHandler alertSaveErrorHandler() {
        DefaultErrorHandler handler = new DefaultErrorHandler(new FixedBackOff(1000L, FixedBackOff.UNLIMITED_ATTEMPTS));
        handler.setCommitRecovered(false);
        return handler;
    }

    @Bean
    AlertSaveListener alertSaveListener(AlertSaveJob job) {
        return new AlertSaveListener(job);
    }

    /** `alerts.new`를 읽는 소비자. 컨테이너 하나 · 스레드 하나라 메시지를 하나씩 차례로 다룬다. */
    static class AlertSaveListener {

        private final AlertSaveJob job;

        AlertSaveListener(AlertSaveJob job) {
            this.job = job;
        }

        @KafkaListener(id = "alert-save", groupId = "${spring.kafka.consumer.group-id:alert-save}", topics = "${alert.save.topic:alerts.new}", concurrency = "1")
        public void onMessage(ConsumerRecord<String, String> record, Acknowledgment ack) {
            String where = record.topic() + "-" + record.partition() + "@" + record.offset();
            job.handle(where, record.value());
            ack.acknowledge();
        }
    }
}
