package com.zerolog.alert;

import static org.assertj.core.api.Assertions.assertThat;

import com.zerolog.alert.web.UserIdFilter;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

/** G07c-T-001 — `X-User-Id`가 없는(게이트웨이를 거치지 않은) 요청은 401이다. */
class UserIdFilterTest {

    private final UserIdFilter filter = new UserIdFilter();

    private MockHttpServletResponse call(String path, String userId) throws Exception {
        MockHttpServletRequest request = new MockHttpServletRequest("GET", path);
        if (userId != null) request.addHeader(UserIdFilter.HEADER, userId);
        MockHttpServletResponse response = new MockHttpServletResponse();
        MockFilterChain chain = new MockFilterChain();
        filter.doFilter(request, response, chain);
        if (chain.getRequest() != null && userId != null) {
            assertThat(request.getAttribute(UserIdFilter.ATTRIBUTE)).isEqualTo(userId.trim());
        }
        return response;
    }

    @Test
    void missingOrBlankUserIdIs401OnAllAlertPaths() throws Exception {
        for (String path : new String[] {"/alerts", "/alerts/summary", "/alerts/stream"}) {
            for (String userId : new String[] {null, "", "  "}) {
                MockHttpServletResponse r = call(path, userId);
                assertThat(r.getStatus()).as(path).isEqualTo(401);
                assertThat(r.getContentAsString()).contains("\"code\":\"UNAUTHORIZED\"");
            }
        }
    }

    @Test
    void userIdFromGatewayPassesThrough() throws Exception {
        assertThat(call("/alerts", "agent-a").getStatus()).isEqualTo(200);
    }

    @Test
    void healthIsNotChecked() throws Exception {
        assertThat(call("/actuator/health", null).getStatus()).isEqualTo(200);
    }
}
