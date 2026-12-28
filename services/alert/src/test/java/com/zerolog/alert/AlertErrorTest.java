package com.zerolog.alert;

import static org.assertj.core.api.Assertions.assertThat;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Instant;
import org.junit.jupiter.api.Test;

/**
 * G07d-T-001 — 목록의 400 · 401. 시험 이름은 스토리 파일(G-07d) 인수조건의 이름과 같다.
 * 503은 DB를 내려야 해서 AlertStoreDownTest에 따로 있다.
 */
class AlertErrorTest extends AlertServiceTestBase {

    static final String A = "agent-a";

    private void assertInvalidParam(String path) throws Exception {
        Response r = get(path, A);
        assertThat(r.status()).as(path).isEqualTo(400);
        assertThat(r.body().path("code").asString()).as(path).isEqualTo("INVALID_PARAM");
        assertThat(r.body().path("message").asString()).as(path).isNotBlank();
    }

    @Test
    void test_alert_invalid_filter_is_400() throws Exception {
        DB.alert("P1", Instant.parse("2026-12-14T10:00:00Z"));
        assertInvalidParam("/alerts?status=PENDING");
    }

    @Test
    void test_alert_invalid_priority_filter_is_400() throws Exception {
        assertInvalidParam("/alerts?priority=P4");
    }

    /** 빈 값 · 소문자 · 허용 값에 섞인 틀린 값도 400이다. 맞는 값만 골라 쓰지 않는다. */
    @Test
    void blankLowercaseOrMixedValuesAre400() throws Exception {
        assertInvalidParam("/alerts?status=");
        assertInvalidParam("/alerts?priority=");
        assertInvalidParam("/alerts?status=new");
        assertInvalidParam("/alerts?status=NEW&status=PENDING");
        assertInvalidParam("/alerts?priority=P1&priority=P0");
    }

    /** G-07 결정 32 — 로그 소스도 허용 값(cloudtrail · aws_waf · web)만 받는다. */
    @Test
    void invalidSourceTypeIs400() throws Exception {
        assertInvalidParam("/alerts?source_type=nginx");
        assertInvalidParam("/alerts?source_type=");
        assertInvalidParam("/alerts?source_type=AWS_WAF");
        assertInvalidParam("/alerts?source_type=web&source_type=nginx");
    }

    @Test
    void allowedValuesStill200() throws Exception {
        assertThat(get("/alerts?status=NEW&status=ACK&status=CLOSED&priority=P1&priority=P2&priority=P3"
                + "&source_type=cloudtrail&source_type=aws_waf&source_type=web", A).status())
                .isEqualTo(200);
    }

    /** 게이트웨이를 거치지 않아 `X-User-Id`가 없으면 목록 · 요약 · 스트림 경로 모두 401이다. */
    @Test
    void test_alert_requires_token() throws Exception {
        HttpClient http = HttpClient.newHttpClient();
        for (String path : new String[] {"/alerts", "/alerts/summary", "/alerts/stream"}) {
            HttpResponse<String> r = http.send(
                    HttpRequest.newBuilder(URI.create("http://localhost:" + port + path)).GET().build(),
                    HttpResponse.BodyHandlers.ofString());
            assertThat(r.statusCode()).as(path).isEqualTo(401);
            assertThat(r.body()).as(path).contains("\"code\":\"UNAUTHORIZED\"");
        }
    }
}
