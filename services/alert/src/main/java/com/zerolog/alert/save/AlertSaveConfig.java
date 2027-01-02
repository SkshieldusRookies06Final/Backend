package com.zerolog.alert.save;

import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import org.apache.kafka.clients.consumer.ConsumerRecord;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.kafka.annotation.KafkaListener;
import org.springframework.kafka.support.Acknowledgment;
import tools.jackson.databind.ObjectMapper;

/**
 * 알림 처리 작업을 켠다(`alert.save.enabled=true` — ADR-176). 목록 · 요약 · 스트림 파드에서는 이 설정이 없다.
 *
 * <p>메시지 하나를 끝낸 뒤(저장 · 중복)에만 그 오프셋을 커밋한다(`ack-mode: manual_immediate`).
 */
@Configuration(proxyBeanMethods = false)
@ConditionalOnProperty(prefix = "alert.save", name = "enabled", havingValue = "true")
public class AlertSaveConfig {

    @Bean
    AlertSaveJob alertSaveJob(JdbcTemplate jdbc, ObjectMapper json, MlProbabilityClient probability) {
        return new AlertSaveJob(new AlertSaveStore(jdbc), json, probability);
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
