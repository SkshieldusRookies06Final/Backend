package login.search.web;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;

class ErrorBodyTest {

    @Test
    void 두_칸만_싣는다() {
        assertThat(ErrorBody.json("UNAUTHORIZED", "인증이 필요합니다."))
                .isEqualTo("{\"code\":\"UNAUTHORIZED\",\"message\":\"인증이 필요합니다.\"}");
    }

    @Test
    void 따옴표와_제어_문자를_이스케이프한다() {
        assertThat(ErrorBody.escape("a\"b\\c\nd\u0001")).isEqualTo("a\\\"b\\\\c\\nd\\u0001");
    }
}
