package com.zerolog.alert.web;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * 게이트웨이를 거친 요청만 받는다(G07c-T-001).
 * 게이트웨이는 토큰을 확인한 뒤 `X-User-Id`를 붙인다. 이 헤더가 없으면 401 UNAUTHORIZED다.
 * 목록 · 요약 · 스트림이 모두 `/alerts` 아래라 같이 막힌다. 상태 확인(`/actuator/**`)은 보지 않는다.
 */
@Component
public class UserIdFilter extends OncePerRequestFilter {

    public static final String HEADER = "X-User-Id";
    /** 확인한 요원 아이디를 컨트롤러에 넘기는 요청 속성 이름. */
    public static final String ATTRIBUTE = "alert.userId";

    private static final byte[] UNAUTHORIZED =
            "{\"code\":\"UNAUTHORIZED\",\"message\":\"인증이 필요합니다\"}".getBytes(StandardCharsets.UTF_8);

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        return !request.getRequestURI().startsWith("/alerts");
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        String userId = request.getHeader(HEADER);
        if (userId == null || userId.isBlank()) {
            response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
            response.setContentType("application/json;charset=UTF-8");
            response.getOutputStream().write(UNAUTHORIZED);
            return;
        }
        request.setAttribute(ATTRIBUTE, userId.trim());
        chain.doFilter(request, response);
    }
}
