package com.zerolog.alert.save;

import static org.assertj.core.api.Assertions.assertThat;

import com.zerolog.alert.AlertDb;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import org.apache.kafka.clients.admin.Admin;
import org.apache.kafka.clients.admin.AdminClientConfig;
import org.apache.kafka.clients.admin.NewTopic;
import org.apache.kafka.clients.admin.OffsetSpec;
import org.apache.kafka.clients.consumer.ConsumerRecord;
import org.apache.kafka.clients.consumer.ConsumerRecords;
import org.apache.kafka.clients.consumer.KafkaConsumer;
import org.apache.kafka.clients.producer.KafkaProducer;
import org.apache.kafka.clients.producer.ProducerRecord;
import org.apache.kafka.common.TopicPartition;
import org.apache.kafka.common.serialization.StringDeserializer;
import org.apache.kafka.common.serialization.StringSerializer;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DriverManagerDataSource;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.testcontainers.kafka.KafkaContainer;
import org.testcontainers.postgresql.PostgreSQLContainer;
import org.testcontainers.utility.MountableFile;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * 알림 처리 작업을 켠 서비스를 실제 Kafka · PostgreSQL 위에 띄운다(G07a-T-002 · G07b-T-001 · G07b-T-003).
 * 토픽에서 읽어 저장하는 것, 형식이 틀린 메시지가 DLQ로 가는 것, 메시지를 끝낼 때마다 오프셋을 커밋하는 것을 본다.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.NONE, properties = {
        "alert.save.enabled=true",
        "alert.save.retry-delays=10ms,20ms,40ms",
        "spring.datasource.hikari.maximum-pool-size=1"})
class AlertSaveKafkaTest {

    static final String TOPIC = "alerts.new";
    static final String DLQ = "logs.dlq.post-normalize";

    static final PostgreSQLContainer POSTGRES = new PostgreSQLContainer("postgres:17-alpine")
            .withCopyFileToContainer(MountableFile.forClasspathResource("db/schema.sql"),
                    "/docker-entrypoint-initdb.d/01_schema.sql");
    static final KafkaContainer KAFKA = new KafkaContainer("apache/kafka:4.3.2");

    static {
        POSTGRES.start();
        KAFKA.start();
        try (Admin admin = Admin.create(Map.of(AdminClientConfig.BOOTSTRAP_SERVERS_CONFIG, KAFKA.getBootstrapServers()))) {
            admin.createTopics(List.of(new NewTopic(TOPIC, 3, (short) 1), new NewTopic(DLQ, 3, (short) 1))).all().get();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    static final AlertDb DB = new AlertDb(POSTGRES);
    static final JsonMapper JSON = JsonMapper.builder().build();
    static final JdbcTemplate ADMIN = new JdbcTemplate(
            new DriverManagerDataSource(POSTGRES.getJdbcUrl(), POSTGRES.getUsername(), POSTGRES.getPassword()));

    @DynamicPropertySource
    static void props(DynamicPropertyRegistry registry) {
        registry.add("spring.datasource.url", POSTGRES::getJdbcUrl);
        registry.add("spring.datasource.username", () -> "alert_service");
        registry.add("spring.datasource.password", () -> "alert_service");
        registry.add("spring.kafka.bootstrap-servers", KAFKA::getBootstrapServers);
    }

    @BeforeEach
    void clean() throws Exception {
        DB.reset();
    }

    @Test
    void 토픽의_탐지_결과를_저장하고_메시지마다_오프셋을_커밋한다() throws Exception {
        List<String> ids = List.of(String.format("%064x", 101), String.format("%064x", 102), String.format("%064x", 103));
        try (KafkaProducer<String, String> p = producer()) {
            for (String id : ids) {
                p.send(new ProducerRecord<>(TOPIC, "R-002|123456789012", AlertSaveJobTest.message(id).toString())).get();
            }
            // 같은 탐지 결과가 또 온다 — 알림은 하나
            p.send(new ProducerRecord<>(TOPIC, "R-002|123456789012", AlertSaveJobTest.message(ids.getFirst()).toString())).get();
        }

        waitUntil(() -> committedAll() && count("alert.alerts") == 3);
        assertThat(count("alert.alert_history")).isEqualTo(3);
    }

    @Test
    void 형식이_틀린_메시지는_DLQ로_가고_뒤의_정상_메시지는_저장된다() throws Exception {
        String bad = "{\"rule_id\":\"R-002\",\"source_type\":\"cloudtrail\"}";
        String good = AlertSaveJobTest.message(String.format("%064x", 201)).toString();
        try (KafkaProducer<String, String> p = producer()) {
            // 같은 키라 같은 파티션에 차례로 들어간다
            p.send(new ProducerRecord<>(TOPIC, "k", bad)).get();
            p.send(new ProducerRecord<>(TOPIC, "k", good)).get();
        }

        waitUntil(() -> committedAll() && count("alert.alerts") == 1);
        JsonNode dlq = readDlq(bad);
        assertThat(dlq.get("stage").asString()).isEqualTo("alert_save");
        assertThat(dlq.get("reason").asString()).isEqualTo("ALERT_INVALID");
    }

    long count(String table) {
        Long n = ADMIN.queryForObject("SELECT count(*) FROM " + table, Long.class);
        return n == null ? 0 : n;
    }

    /** 소비자 그룹 alert-save가 모든 파티션의 끝까지 커밋했는가. */
    static boolean committedAll() throws Exception {
        try (Admin admin = Admin.create(Map.of(AdminClientConfig.BOOTSTRAP_SERVERS_CONFIG, KAFKA.getBootstrapServers()))) {
            var committed = admin.listConsumerGroupOffsets("alert-save").partitionsToOffsetAndMetadata().get();
            Map<TopicPartition, OffsetSpec> latest = new java.util.HashMap<>();
            for (int i = 0; i < 3; i++) {
                latest.put(new TopicPartition(TOPIC, i), OffsetSpec.latest());
            }
            var ends = admin.listOffsets(latest).all().get();
            for (var e : ends.entrySet()) {
                long end = e.getValue().offset();
                var c = committed.get(e.getKey());
                if (end > 0 && (c == null || c.offset() < end)) {
                    return false;
                }
            }
            return true;
        }
    }

    static JsonNode readDlq(String original) {
        Properties props = new Properties();
        props.put("bootstrap.servers", KAFKA.getBootstrapServers());
        props.put("group.id", "test-dlq-" + System.nanoTime());
        props.put("auto.offset.reset", "earliest");
        try (KafkaConsumer<String, String> c = new KafkaConsumer<>(props, new StringDeserializer(), new StringDeserializer())) {
            c.subscribe(List.of(DLQ));
            long until = System.currentTimeMillis() + 20_000;
            while (System.currentTimeMillis() < until) {
                ConsumerRecords<String, String> records = c.poll(Duration.ofMillis(500));
                for (ConsumerRecord<String, String> r : records) {
                    JsonNode v = JSON.readTree(r.value());
                    if (original.equals(v.get("original").asString())) {
                        assertThat(r.key()).isEqualTo("cloudtrail");
                        return v;
                    }
                }
            }
        }
        throw new AssertionError("DLQ에 없다: " + original);
    }

    static KafkaProducer<String, String> producer() {
        return new KafkaProducer<>(Map.of("bootstrap.servers", KAFKA.getBootstrapServers(), "acks", "all"),
                new StringSerializer(), new StringSerializer());
    }

    interface Check {
        boolean ok() throws Exception;
    }

    static void waitUntil(Check check) throws Exception {
        long until = System.currentTimeMillis() + 30_000;
        while (System.currentTimeMillis() < until) {
            if (check.ok()) {
                return;
            }
            Thread.sleep(200);
        }
        assertThat(check.ok()).as("30초 안에 되지 않았다").isTrue();
    }
}
