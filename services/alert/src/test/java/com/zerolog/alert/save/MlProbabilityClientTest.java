package com.zerolog.alert.save;

import static org.assertj.core.api.Assertions.assertThat;

import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.json.JsonMapper;

/**
 * 정탐 확률 요청(G07a-T-004). 흉내 ML 서버(JDK HttpServer)에 대고 성공 · 실패 · 늦은 응답을 본다.
 * 받은 확률은 가짜 저장소에 모은다 — DB에 쓰는 것은 AlertSaveJobTest가 본다.
 */
class MlProbabilityClientTest {

    static final Duration TIMEOUT = Duration.ofMillis(800);  // 시험이 빨리 끝나게 ml_predict_timeout_seconds를 줄였다
    static final JsonMapper JSON = JsonMapper.builder().build();
    static final String MESSAGE = "{\"detection_id\": \"ab\",  \"engine\":\"simple\", \"url_path\":\"/x\"}";

    HttpServer server;
    ExecutorService executor;
    final List<Map<String, String>> received = new CopyOnWriteArrayList<>();
    final List<double[]> saved = new CopyOnWriteArrayList<>();
    final AtomicReference<Reply> reply = new AtomicReference<>(new Reply(200, "{\"probability\": 0.87}", 0));
    MlProbabilityClient client;

    record Reply(int status, String body, long delayMillis) {
    }

    @BeforeEach
    void start() throws IOException {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.setExecutor(Executors.newCachedThreadPool());
        server.createContext("/", exchange -> {
            String body = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            received.add(Map.of("method", exchange.getRequestMethod(),
                    "path", exchange.getRequestURI().getPath(),
                    "contentType", String.valueOf(exchange.getRequestHeaders().getFirst("Content-Type")),
                    "body", body));
            Reply r = reply.get();
            try {
                Thread.sleep(r.delayMillis());
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            byte[] out = r.body().getBytes(StandardCharsets.UTF_8);
            try {
                exchange.sendResponseHeaders(r.status(), out.length);
                try (OutputStream os = exchange.getResponseBody()) {
                    os.write(out);
                }
            } catch (IOException ignored) {
                // 부르는 쪽이 기다리다 끊었다
            }
        });
        server.start();
        executor = Executors.newSingleThreadExecutor();
        client = new MlProbabilityClient("http://127.0.0.1:" + server.getAddress().getPort() + "/", TIMEOUT,
                executor, JSON, (id, p) -> saved.add(new double[]{id, p}));
    }

    @AfterEach
    void stop() {
        server.stop(0);
        executor.shutdownNow();
    }

    void waitReceived(int n) throws InterruptedException {
        for (int i = 0; i < 100 && received.size() < n; i++) {
            Thread.sleep(30);
        }
        assertThat(received).hasSize(n);
    }

    /** 응답을 다 다룰 만큼(시간 초과 포함) 기다린다. */
    void settle() throws InterruptedException {
        Thread.sleep(TIMEOUT.toMillis() + 700);
    }

    @Test
    void 성공하면_받은_확률을_그_알림에_저장한다() throws Exception {
        client.request(42, MESSAGE);
        waitReceived(1);
        settle();

        assertThat(saved).hasSize(1);
        assertThat(saved.get(0)[0]).isEqualTo(42);
        assertThat(saved.get(0)[1]).isEqualTo(0.87);
    }

    @Test
    void 본문은_받은_메시지_그대로이고_POST_predict로_간다() throws Exception {
        client.request(1, MESSAGE);
        waitReceived(1);

        Map<String, String> req = received.get(0);
        assertThat(req.get("method")).isEqualTo("POST");
        assertThat(req.get("path")).isEqualTo("/predict");  // 주소 끝의 / 는 하나로 붙는다
        assertThat(req.get("contentType")).startsWith("application/json");
        assertThat(req.get("body")).isEqualTo(MESSAGE);  // 공백까지 고치지 않는다
    }

    @Test
    void 경계값_0과_1은_저장한다() throws Exception {
        reply.set(new Reply(200, "{\"probability\": 0}", 0));
        client.request(1, MESSAGE);
        waitReceived(1);
        reply.set(new Reply(200, "{\"probability\": 1.0}", 0));
        client.request(2, MESSAGE);
        waitReceived(2);
        settle();

        assertThat(saved).extracting(s -> s[1]).containsExactlyInAnyOrder(0.0, 1.0);
    }

    @Test
    void 상태가_200이_아니면_저장하지_않고_다시_시도하지_않는다() throws Exception {
        reply.set(new Reply(500, "{\"error\": \"boom\"}", 0));
        client.request(1, MESSAGE);
        waitReceived(1);
        settle();

        assertThat(saved).isEmpty();
        assertThat(received).hasSize(1);
    }

    @Test
    void 범위를_벗어나거나_숫자가_아닌_응답은_저장하지_않는다() throws Exception {
        List<String> bodies = List.of("{\"probability\": 1.5}", "{\"probability\": -0.1}",
                "{\"probability\": \"0.5\"}", "{\"probability\": null}", "{}", "not json", "[0.5]");
        for (int i = 0; i < bodies.size(); i++) {
            reply.set(new Reply(200, bodies.get(i), 0));
            client.request(i, MESSAGE);
            waitReceived(i + 1);
        }
        settle();

        assertThat(saved).isEmpty();
        assertThat(received).hasSize(bodies.size());  // 하나에 한 번씩 — 다시 시도 없음
    }

    @Test
    void 시간_안에_응답이_없으면_실패이고_늦게_온_값은_저장하지_않는다() throws Exception {
        reply.set(new Reply(200, "{\"probability\": 0.4}", TIMEOUT.toMillis() + 1000));
        client.request(1, MESSAGE);
        waitReceived(1);
        Thread.sleep(TIMEOUT.toMillis() + 1500);  // 늦은 응답이 실제로 돌아온 뒤에 본다

        assertThat(saved).isEmpty();
        assertThat(received).hasSize(1);
    }

    @Test
    void 응답을_기다리지_않고_바로_돌아온다() {
        reply.set(new Reply(200, "{\"probability\": 0.4}", 2000));
        long started = System.nanoTime();
        client.request(1, MESSAGE);
        assertThat(Duration.ofNanos(System.nanoTime() - started)).isLessThan(Duration.ofMillis(300));
    }

    @Test
    void ML_서비스가_멈춰_있어도_던지지_않고_저장하지_않는다() throws Exception {
        int closedPort;
        try (ServerSocket s = new ServerSocket(0)) {
            closedPort = s.getLocalPort();
        }
        MlProbabilityClient down = new MlProbabilityClient("http://127.0.0.1:" + closedPort, TIMEOUT, executor, JSON,
                (id, p) -> saved.add(new double[]{id, p}));

        down.request(1, MESSAGE);
        settle();

        assertThat(saved).isEmpty();
    }

    @Test
    void 저장이_실패해도_던지지_않는다() throws Exception {
        MlProbabilityClient failing = new MlProbabilityClient("http://127.0.0.1:" + server.getAddress().getPort(),
                TIMEOUT, executor, JSON, (id, p) -> {
                    throw new IllegalStateException("DB 없음");
                });
        failing.request(1, MESSAGE);
        waitReceived(1);
        settle();
        // 던지지 않았고, 같은 실행기가 다음 요청도 다룬다
        client.request(2, MESSAGE);
        waitReceived(2);
        settle();
        assertThat(saved).hasSize(1);
    }
}
