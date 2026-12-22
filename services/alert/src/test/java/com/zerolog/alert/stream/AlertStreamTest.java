package com.zerolog.alert.stream;

import static org.assertj.core.api.Assertions.assertThat;

import com.zerolog.alert.AlertServiceTestBase;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.test.context.TestPropertySource;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * G07e-T-001 — 새 알림이 연결된 모든 스트림에 간다. 실제 PostgreSQL 17 위에서 HTTP로 스트림에 연결해 받은 줄을 본다.
 * 주기를 짧게(새 알림 1초 · ping 1초) 두어 시험이 오래 걸리지 않게 한다.
 */
@TestPropertySource(properties = {"alert.stream-poll-seconds=1", "alert.stream-heartbeat-seconds=1"})
class AlertStreamTest extends AlertServiceTestBase {

    static final Instant T = Instant.parse("2026-12-14T10:00:00Z");
    private static final JsonMapper JSON = JsonMapper.builder().build();

    @Autowired
    AlertStreamPoller poller;

    @Autowired
    AlertStreamHub hub;

    private final List<Stream<String>> opened = new ArrayList<>();

    /** 테이블을 비우면 번호가 1부터 다시 시작하므로 커서를 처음 상태로 돌리고, 새 커서(max = 0)가 정해질 때까지 기다린다. */
    @BeforeEach
    void resetCursor() throws Exception {
        poller.resetCursor();
        waitUntil(() -> poller.cursor() != null);
    }

    /** 연 스트림을 닫는다. 닫힌 연결은 다음 보내기 때 허브에서 빠진다. */
    @AfterEach
    void closeStreams() {
        opened.forEach(Stream::close);
    }

    /** 스트림에 연결하고, 받은 줄을 하나씩 큐에 쌓는 읽기 스레드를 띄운다. */
    private BlockingQueue<String> connect(String userId) throws Exception {
        HttpRequest request = HttpRequest.newBuilder(URI.create("http://localhost:" + port + "/alerts/stream"))
                .header("X-User-Id", userId).header("Accept", "text/event-stream").GET().build();
        HttpResponse<Stream<String>> res = HttpClient.newHttpClient().send(request, HttpResponse.BodyHandlers.ofLines());
        assertThat(res.statusCode()).isEqualTo(200);
        assertThat(res.headers().firstValue("Content-Type").orElse("")).startsWith("text/event-stream");
        opened.add(res.body());
        BlockingQueue<String> lines = new LinkedBlockingQueue<>();
        Thread reader = new Thread(() -> {
            try {
                res.body().forEach(lines::add);
            } catch (RuntimeException closed) {
                // 시험이 끝나 스트림을 닫으면 여기로 온다
            }
        });
        reader.setDaemon(true);
        reader.start();
        return lines;
    }

    /** 다음 `alert.created` 이벤트 하나(event · id · data 줄)를 기다려 돌려준다. ping 줄은 건너뛴다. */
    private Event nextEvent(BlockingQueue<String> lines, long seconds) throws Exception {
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(seconds);
        String event = null;
        String id = null;
        while (System.nanoTime() < deadline) {
            String line = lines.poll(200, TimeUnit.MILLISECONDS);
            if (line == null) continue;
            if (line.startsWith("event:")) event = line.substring(6).trim();
            else if (line.startsWith("id:")) id = line.substring(3).trim();
            else if (line.startsWith("data:") && event != null) {
                return new Event(event, id, JSON.readTree(line.substring(5).trim()));
            }
        }
        return null;
    }

    private record Event(String name, String id, JsonNode data) {
    }

    private static void waitUntil(java.util.function.BooleanSupplier ok) throws InterruptedException {
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
        while (!ok.getAsBoolean() && System.nanoTime() < deadline) {
            Thread.sleep(50);
        }
        assertThat(ok.getAsBoolean()).isTrue();
    }

    @Test
    void newAlertIsPushedAsAlertCreated() throws Exception {
        DB.rule("R-002", "루트 계정 사용");
        BlockingQueue<String> lines = connect("agent-a");

        long id = DB.alert("P1", T, "R-002", null);

        Event e = nextEvent(lines, 5);
        assertThat(e).isNotNull();
        assertThat(e.name()).isEqualTo("alert.created");
        assertThat(e.id()).isEqualTo(String.valueOf(id));
        // data는 목록과 같은 알림 응답 모양(snake_case)이고 rule_name이 붙는다
        assertThat(e.data().path("id").asLong()).isEqualTo(id);
        assertThat(e.data().path("rule_name").asString()).isEqualTo("루트 계정 사용");
        assertThat(e.data().path("status").asString()).isEqualTo("NEW");
        assertThat(e.data().has("ml_probability")).isTrue();
    }

    /** 연결 전부터 있던 알림은 보내지 않는다(목록으로 이미 보인다). 그 뒤에 생긴 것만 간다. */
    @Test
    void existingAlertsAreNotPushed() throws Exception {
        DB.alert("P1", T);
        poller.resetCursor();
        waitUntil(() -> poller.cursor() != null && poller.cursor() >= 1);
        BlockingQueue<String> lines = connect("agent-a");

        long later = DB.alert("P2", T);

        Event e = nextEvent(lines, 5);
        assertThat(e).isNotNull();
        assertThat(e.id()).isEqualTo(String.valueOf(later));
    }

    /** 연결한 모든 화면에 같은 알림이 간다(새 알림은 모두에게 보인다). */
    @Test
    void everyConnectionGetsTheSameAlert() throws Exception {
        BlockingQueue<String> a = connect("agent-a");
        BlockingQueue<String> b = connect("agent-b");

        long id = DB.alert("P1", T);

        assertThat(nextEvent(a, 5).id()).isEqualTo(String.valueOf(id));
        assertThat(nextEvent(b, 5).id()).isEqualTo(String.valueOf(id));
    }

    /** 여러 건이 한꺼번에 오면 번호 순으로 간다. */
    @Test
    void alertsArePushedInIdOrder() throws Exception {
        BlockingQueue<String> lines = connect("agent-a");

        long first = DB.alert("P3", T);
        long second = DB.alert("P1", T);
        long third = DB.alert("P2", T);

        assertThat(nextEvent(lines, 5).id()).isEqualTo(String.valueOf(first));
        assertThat(nextEvent(lines, 5).id()).isEqualTo(String.valueOf(second));
        assertThat(nextEvent(lines, 5).id()).isEqualTo(String.valueOf(third));
    }

    /** 새 알림만 민다. 이미 보낸 알림이 확인(ACK)으로 바뀌어도 다시 보내지 않는다. */
    @Test
    void changedAlertIsNotPushedAgain() throws Exception {
        BlockingQueue<String> lines = connect("agent-a");
        long id = DB.alert("P1", T);
        assertThat(nextEvent(lines, 5).id()).isEqualTo(String.valueOf(id));

        DB.execute("UPDATE alert.alerts SET status = 'ACK', assignee_id = 'agent-a' WHERE id = " + id);

        assertThat(nextEvent(lines, 3)).isNull();
    }

    /** 알림이 없어도 주기마다 `: ping` 주석 줄이 간다(ALB가 유휴 연결을 끊지 않게). */
    @Test
    void pingIsSentWhileIdle() throws Exception {
        BlockingQueue<String> lines = connect("agent-a");

        String line;
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
        do {
            line = lines.poll(200, TimeUnit.MILLISECONDS);
        } while ((line == null || !line.startsWith(":")) && System.nanoTime() < deadline);

        assertThat(line).isEqualTo(": ping");
    }
}
