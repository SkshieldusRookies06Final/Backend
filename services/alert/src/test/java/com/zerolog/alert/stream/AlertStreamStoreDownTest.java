package com.zerolog.alert.stream;

import static org.assertj.core.api.Assertions.assertThat;

import java.net.ServerSocket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

/**
 * G07e-T-001 — PostgreSQL에 닿지 못해도 스트림 연결은 끊지 않는다. `: ping`은 계속 가고, 커서는 정하지 못한 채로 남아
 * DB가 돌아오면 그때 `max(id)`로 정한다. 아무도 듣지 않는 포트를 DB 주소로 준다.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
        properties = {"alert.stream-poll-seconds=1", "alert.stream-heartbeat-seconds=1"})
class AlertStreamStoreDownTest {

    @LocalServerPort
    int port;

    @Autowired
    AlertStreamPoller poller;

    @DynamicPropertySource
    static void deadDatabase(DynamicPropertyRegistry registry) throws Exception {
        int closedPort;
        try (ServerSocket s = new ServerSocket(0)) {
            closedPort = s.getLocalPort();
        }
        registry.add("spring.datasource.url", () -> "jdbc:postgresql://localhost:" + closedPort + "/zerolog");
        registry.add("spring.datasource.username", () -> "alert_service");
        registry.add("spring.datasource.password", () -> "alert_service");
    }

    @Test
    void streamStaysOpenAndPingsWhileStoreIsDown() throws Exception {
        HttpRequest request = HttpRequest.newBuilder(URI.create("http://localhost:" + port + "/alerts/stream"))
                .header("X-User-Id", "agent-a").header("Accept", "text/event-stream").GET().build();
        HttpResponse<Stream<String>> res = HttpClient.newHttpClient().send(request, HttpResponse.BodyHandlers.ofLines());

        // 연결할 때 DB를 보지 않으므로 200으로 열린다
        assertThat(res.statusCode()).isEqualTo(200);
        try (Stream<String> body = res.body()) {
            // 받은 줄은 읽기 스레드가 큐에 쌓는다. 기다림에는 끝(5초)을 둔다 — ping이 안 오면 멈추지 않고 실패한다.
            BlockingQueue<String> lines = new LinkedBlockingQueue<>();
            Thread reader = new Thread(() -> {
                try {
                    body.forEach(lines::add);
                } catch (RuntimeException closed) {
                    // 시험이 끝나 스트림을 닫으면 여기로 온다
                }
            });
            reader.setDaemon(true);
            reader.start();

            // DB 주기 작업이 실패해도 ping은 계속 간다. 두 번 받으면 연결이 살아 있는 것이다.
            int pings = 0;
            long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
            while (pings < 2 && System.nanoTime() < deadline) {
                String line = lines.poll(200, TimeUnit.MILLISECONDS);
                if (": ping".equals(line)) pings++;
            }
            assertThat(pings).isEqualTo(2);
        }
        // DB에 닿지 못했으니 커서는 아직 정하지 못했다(다음 주기에 다시 읽는다)
        assertThat(poller.cursor()).isNull();
    }
}
