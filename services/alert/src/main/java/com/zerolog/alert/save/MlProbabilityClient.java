package com.zerolog.alert.save;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.OptionalDouble;
import java.util.concurrent.Executor;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

/**
 * 정탐 확률 요청 — ML 서비스의 `POST /predict`(G-07 명세 "정탐 확률 요청" · ADR-177 · ADR-178 · G07a-T-004).
 *
 * <ul>
 *   <li>요청 본문은 받은 메시지 값 그대로다(`http_method` · `url_path` · `url_query` 포함 — ADR-167).</li>
 *   <li>응답은 200과 `{"probability": 0 이상 1 이하 실수}`. 그 밖의 상태 · 범위 밖 값 · 숫자가 아닌 값 · 읽지 못한 본문은 실패다.</li>
 *   <li>`ml_predict_timeout_seconds` 안에 응답이 오지 않으면 실패다. 다시 시도하지 않는다.</li>
 *   <li>응답을 기다리지 않는다 — {@link #request}는 보내 놓고 바로 돌아오고, 응답은 따로 받아 저장한다.</li>
 *   <li>실패하면 정탐 확률은 비어 있다. 로그는 Warn이다. 지난 알림을 나중에 채우지 않는다.</li>
 * </ul>
 */
public class MlProbabilityClient implements ProbabilityRequester {

    private static final Logger log = LoggerFactory.getLogger(MlProbabilityClient.class);

    private final HttpClient http;
    private final Executor executor;
    private final URI predict;
    private final Duration timeout;
    private final ObjectMapper json;
    private final Sink sink;

    /**
     * @param baseUrl  `ml_service_url`(예: `http://ml-service:8000`)
     * @param timeout  `ml_predict_timeout_seconds`
     * @param executor 응답을 받아 저장하는 쪽이 도는 곳. 알림 처리 작업의 리스너 스레드와 따로 돈다
     * @param sink     받은 확률을 저장한다(보통 {@link ProbabilityStore#save})
     */
    public MlProbabilityClient(String baseUrl, Duration timeout, Executor executor, ObjectMapper json, Sink sink) {
        this.predict = URI.create(baseUrl.replaceAll("/+$", "") + "/predict");
        this.timeout = timeout;
        this.json = json;
        this.sink = sink;
        this.executor = executor;
        this.http = HttpClient.newBuilder()
                .connectTimeout(timeout)
                .executor(executor)
                .version(HttpClient.Version.HTTP_1_1)
                .build();
    }

    /** 받은 확률을 저장하는 곳. */
    @FunctionalInterface
    public interface Sink {
        void save(long alertId, double probability);
    }

    @Override
    public void request(long alertId, String message) {
        HttpRequest req = HttpRequest.newBuilder(predict)
                .timeout(timeout)
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(message))
                .build();
        try {
            http.sendAsync(req, HttpResponse.BodyHandlers.ofString())
                    .whenCompleteAsync((resp, err) -> finish(alertId, resp, err), executor);
        } catch (RuntimeException e) {  // 보내기 전에 실패해도 알림 저장에는 영향이 없다
            log.warn("정탐 확률 요청 실패 alert_id={} — 보내지 못했다: {}", alertId, e.toString());
        }
    }

    private void finish(long alertId, HttpResponse<String> resp, Throwable err) {
        if (err != null) {
            log.warn("정탐 확률 요청 실패 alert_id={} — {}", alertId, err.toString());
            return;
        }
        if (resp.statusCode() != 200) {
            log.warn("정탐 확률 요청 실패 alert_id={} — 상태 {}", alertId, resp.statusCode());
            return;
        }
        OptionalDouble p = probability(resp.body());
        if (p.isEmpty()) {
            log.warn("정탐 확률 요청 실패 alert_id={} — 응답이 0 이상 1 이하 실수가 아니다: {}", alertId,
                    abbreviate(resp.body()));
            return;
        }
        try {
            sink.save(alertId, p.getAsDouble());
            log.info("정탐 확률 저장 alert_id={} probability={}", alertId, p.getAsDouble());
        } catch (RuntimeException e) {
            log.warn("정탐 확률 저장 실패 alert_id={} — {}", alertId, e.toString());
        }
    }

    /** 응답 본문에서 확률을 꺼낸다. 0 이상 1 이하 실수가 아니면 비운다. */
    OptionalDouble probability(String body) {
        try {
            JsonNode node = json.readTree(body);
            JsonNode v = node == null ? null : node.get("probability");
            if (v == null || !v.isNumber()) {
                return OptionalDouble.empty();
            }
            double d = v.doubleValue();
            return Double.isFinite(d) && d >= 0.0 && d <= 1.0 ? OptionalDouble.of(d) : OptionalDouble.empty();
        } catch (RuntimeException e) {
            return OptionalDouble.empty();
        }
    }

    private static String abbreviate(String s) {
        return s == null ? "null" : s.length() <= 200 ? s : s.substring(0, 200) + "…";
    }
}
