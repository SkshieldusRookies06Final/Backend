package com.zerolog.alert;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;

/**
 * G07c-T-003 — 목록의 거르기와 보이는 범위. 시험 이름은 스토리 파일(G-07c) 인수조건의 이름과 같다.
 * 발생 시각을 1초씩 앞으로 당겨 넣어, 같은 등급 안에서 먼저 넣은 알림이 목록 앞에 오게 한다.
 */
class AlertListFilterTest extends AlertServiceTestBase {

    static final Instant T = Instant.parse("2026-12-14T10:00:00Z");
    static final String A = "agent-a";
    static final String B = "agent-b";

    private static List<Long> ids(JsonNode body) {
        List<Long> ids = new ArrayList<>();
        body.path("items").forEach(item -> ids.add(item.path("id").asLong()));
        return ids;
    }

    @Test
    void test_alert_list_shows_acked_only_to_assignee() throws Exception {
        long fresh = DB.alert("P1", T);
        long ackedByA = DB.ack("P1", T.minusSeconds(1), A);
        DB.ack("P1", T.minusSeconds(2), B);

        Response r = get("/alerts", A);

        assertThat(r.status()).isEqualTo(200);
        assertThat(ids(r.body())).containsExactly(fresh, ackedByA);
        assertThat(r.body().path("total").asLong()).isEqualTo(2);
    }

    @Test
    void test_alert_list_closed_visible_to_all() throws Exception {
        long closedByB = DB.closed("P1", T, B, "TRUE_POSITIVE");

        Response r = get("/alerts?status=CLOSED", A);

        assertThat(r.status()).isEqualTo(200);
        assertThat(ids(r.body())).containsExactly(closedByB);
    }

    @Test
    void test_alert_list_default_open_only() throws Exception {
        long fresh = DB.alert("P1", T);
        long ackedByA = DB.ack("P1", T.minusSeconds(1), A);
        DB.closed("P1", T.minusSeconds(2), A, "BENIGN");

        Response r = get("/alerts", A);

        assertThat(r.status()).isEqualTo(200);
        assertThat(ids(r.body())).containsExactly(fresh, ackedByA);
    }

    @Test
    void test_alert_list_filters_by_priority() throws Exception {
        long p1 = DB.alert("P1", T);
        DB.alert("P2", T);
        DB.alert("P3", T);

        Response r = get("/alerts?priority=P1", A);

        assertThat(r.status()).isEqualTo(200);
        assertThat(ids(r.body())).containsExactly(p1);
    }

    /** `status`를 여러 번 주면 합친다. ACK는 거를 때도 담당 요원 것만 남는다. */
    @Test
    void repeatedStatusIsCombinedAndAckStaysScoped() throws Exception {
        long fresh = DB.alert("P2", T);
        long closed = DB.closed("P2", T.minusSeconds(1), B, "FALSE_POSITIVE");
        long ackedByA = DB.ack("P2", T.minusSeconds(2), A);
        DB.ack("P2", T.minusSeconds(3), B);

        assertThat(ids(get("/alerts?status=NEW&status=CLOSED", A).body())).containsExactly(fresh, closed);
        assertThat(ids(get("/alerts?status=ACK", A).body())).containsExactly(ackedByA);
    }

    /** 모르는 쿼리(예: 전체 보기 `scope`)는 무시한다 — 다른 요원의 ACK가 보이지 않는다. */
    @Test
    void unknownQueryIsIgnored() throws Exception {
        long fresh = DB.alert("P1", T);
        DB.ack("P1", T.minusSeconds(1), B);

        Response r = get("/alerts?scope=all", A);

        assertThat(r.status()).isEqualTo(200);
        assertThat(ids(r.body())).containsExactly(fresh);
    }

    /** `total`도 거르기와 보이는 범위를 적용한 수다. */
    @Test
    void totalFollowsFilterAndScope() throws Exception {
        DB.alert("P1", T);
        DB.alert("P2", T);
        DB.ack("P1", T, B);
        DB.closed("P1", T, A, "TRUE_POSITIVE");

        assertThat(get("/alerts", A).body().path("total").asLong()).isEqualTo(2);
        assertThat(get("/alerts?priority=P1", A).body().path("total").asLong()).isEqualTo(1);
    }

    /** G-07 결정 32 — 로그 소스로 거른다. total도 같은 거르기를 따른다. */
    @Test
    void filtersBySourceType() throws Exception {
        long waf = DB.alert("P1", T);
        DB.sourceType(waf, "aws_waf");
        DB.alert("P1", T.minusSeconds(1)); // cloudtrail

        Response r = get("/alerts?source_type=aws_waf", A);

        assertThat(r.status()).isEqualTo(200);
        assertThat(ids(r.body())).containsExactly(waf);
        assertThat(r.body().path("total").asLong()).isEqualTo(1);
    }

    /** `source_type`을 여러 번 주면 합치고, 없으면 셋 다다. */
    @Test
    void repeatedSourceTypeIsCombinedAndDefaultIsAll() throws Exception {
        long waf = DB.alert("P1", T);
        DB.sourceType(waf, "aws_waf");
        long web = DB.alert("P1", T.minusSeconds(1));
        DB.sourceType(web, "web");
        long trail = DB.alert("P1", T.minusSeconds(2));

        assertThat(ids(get("/alerts?source_type=aws_waf&source_type=web", A).body())).containsExactly(waf, web);
        assertThat(ids(get("/alerts", A).body())).containsExactly(waf, web, trail);
    }
}
