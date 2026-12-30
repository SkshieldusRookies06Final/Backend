package login.search.es;

import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.List;

/**
 * 기간이 걸친 한국 날짜의 이벤트 색인을 고른다(G-08 "색인 고르기").
 *
 * <p>색인 이름은 G-05의 {@code load_index_pattern}({@code events-yyyy.MM.dd})이고 날짜는 {@code @timestamp}의 한국 날짜다.
 * UTC 날짜로 고르면 하루의 끝 9시간이 빠진다.
 */
final class EventIndices {

    private static final ZoneId KST = ZoneId.of("Asia/Seoul");
    private static final DateTimeFormatter INDEX_NAME = DateTimeFormatter.ofPattern("'events-'yyyy.MM.dd");

    private EventIndices() {
    }

    /** {@code from}은 넣고 {@code to}는 넣지 않는다. 빈 구간이면 색인도 없다. */
    static List<String> between(Instant from, Instant to) {
        if (!from.isBefore(to)) {
            return List.of();
        }
        LocalDate first = LocalDate.ofInstant(from, KST);
        LocalDate last = LocalDate.ofInstant(to.minusNanos(1), KST); // to가 자정이면 그날 색인은 보지 않는다
        return first.datesUntil(last.plusDays(1)).map(INDEX_NAME::format).toList();
    }
}
