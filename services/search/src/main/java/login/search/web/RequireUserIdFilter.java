package login.search.web;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * 게이트웨이를 거치지 않은 요청을 거절한다(TH-17 · G08a-T-001).
 *
 * <p>게이트웨이가 토큰을 확인하고 {@code X-User-Id}를 붙인다. 이 서비스는 토큰을 다시 풀지 않는다(ADR-127).
 * {@code X-User-Id}가 없거나 공백뿐이면 401 {@code UNAUTHORIZED}다.
 *
 * <p>준비 확인 · 살아 있음 확인({@code /actuator/**})은 쿠버네티스가 직접 부르므로 거르지 않는다.
 */
@Component
@Order(Ordered.HIGHEST_PRECEDENCE)
public class RequireUserIdFilter extends OncePerRequestFilter {

    static final String USER_ID_HEADER = "X-User-Id";

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        String path = request.getRequestURI().substring(request.getContextPath().length());
        return path.equals("/actuator") || path.startsWith("/actuator/");
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        String userId = request.getHeader(USER_ID_HEADER);
        if (userId == null || userId.isBlank()) {
            response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
            response.setCharacterEncoding(StandardCharsets.UTF_8.name());
            response.setContentType(MediaType.APPLICATION_JSON_VALUE);
            response.getWriter().write(ErrorBody.json("UNAUTHORIZED", "인증이 필요합니다."));
            return;
        }
        chain.doFilter(request, response);
    }
}
