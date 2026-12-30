package login.search.es;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Instant;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

class EventIndicesTest {

    @ParameterizedTest(name = "{0} ~ {1} → {2}")
    @CsvSource(nullValues = "없음", value = {
            // 한국 날짜는 UTC 15:00에 바뀐다
            "2026-12-14T14:00:00Z, 2026-12-14T14:59:59.999Z, events-2026.12.14",
            "2026-12-14T14:59:59.999Z, 2026-12-14T15:00:00.001Z, events-2026.12.14 events-2026.12.15",
            "2026-12-14T15:00:00Z, 2026-12-14T16:00:00Z, events-2026.12.15",
            // 끝은 넣지 않는다. 끝이 한국 자정이면 그날 색인은 고르지 않는다
            "2026-12-14T14:00:00Z, 2026-12-14T15:00:00Z, events-2026.12.14",
            "2026-12-30T15:00:00Z, 2027-01-01T00:00:00Z, events-2026.12.31 events-2027.01.01",
            // 빈 구간
            "2026-12-14T05:00:00Z, 2026-12-14T05:00:00Z, 없음",
            "2026-12-14T06:00:00Z, 2026-12-14T05:00:00Z, 없음"})
    void 기간이_걸친_한국_날짜의_색인을_고른다(Instant from, Instant to, String expected) {
        assertThat(EventIndices.between(from, to))
                .isEqualTo(expected == null ? List.of() : List.of(expected.split(" ")));
    }

    @Test
    void 이레_기간은_색인_여덟_개까지_걸친다() {
        assertThat(EventIndices.between(Instant.parse("2026-12-07T05:00:00Z"), Instant.parse("2026-12-14T05:00:00Z")))
                .hasSize(8).startsWith("events-2026.12.07").endsWith("events-2026.12.14");
    }
}
